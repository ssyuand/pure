use pure_discord::config::Config;
use pure_discord::daemon::{
    HealthTelemetry, MessageAction, process_message_create, sync_presence_op3_if_changed,
};
use pure_discord::json;
use pure_discord::quick_cmd::{
    QUOTA_STALE_SECS, QuickCmd, parse_quick_cmd, render_alerts_at, render_quick_cmd_with_paths,
    render_quota_at,
};
use pure_discord::store::{
    PRESENCE_DEFAULT_TEXT, PresenceState, apply_status_at, mark_message_received_at,
    promote_received_to_working_at, read_presence_or_default, read_snapshot_or_default,
    save_snapshot_atomic, settle_state_on_send_at,
};
use pure_fsm::{ChatSnapshot, ChatState, TaskEntry};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-handoff-{label}-{}-{seq}-{nanos}",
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

#[cfg(unix)]
fn assert_mode_0600(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected 0600 on {}, got {mode:o}", path.display());
}

#[test]
fn parse_quick_cmd_supports_chinese_and_new_readonly_aliases() {
    for (input, expected) in [
        ("task", QuickCmd::Task),
        ("!task", QuickCmd::Task),
        ("任務", QuickCmd::Task),
        ("待辦", QuickCmd::Task),
        ("進度", QuickCmd::Task),
        ("清單", QuickCmd::Task),
        ("  任務 \n", QuickCmd::Task),
        ("status", QuickCmd::Status),
        ("!status", QuickCmd::Status),
        ("狀態", QuickCmd::Status),
        ("健康", QuickCmd::Status),
        ("ping", QuickCmd::Status),
        ("PING", QuickCmd::Status),
        ("在嗎", QuickCmd::Status),
        ("quota", QuickCmd::Quota),
        ("!quota", QuickCmd::Quota),
        ("usage", QuickCmd::Quota),
        ("!usage", QuickCmd::Quota),
        ("QUOTA", QuickCmd::Quota),
        ("額度", QuickCmd::Quota),
        ("用量", QuickCmd::Quota),
        ("  額度\t", QuickCmd::Quota),
        ("fleet", QuickCmd::Alerts),
        ("!fleet", QuickCmd::Alerts),
        ("alerts", QuickCmd::Alerts),
        ("!alerts", QuickCmd::Alerts),
        ("FLEET", QuickCmd::Alerts),
        ("異常", QuickCmd::Alerts),
    ] {
        assert_eq!(parse_quick_cmd(input), Some(expected), "input={input:?}");
    }

    for neg in [
        "",
        "   ",
        "好",
        "ok",
        "OK",
        "收到",
        "行",
        "任務清單",
        "看一下進度",
        "在嗎?",
        "ping me",
        "!!quota",
        "quota check",
        "額度還有嗎",
        "用量報告",
        "fleet status",
        "異常?",
        "任務\n異常",
    ] {
        assert_eq!(parse_quick_cmd(neg), None, "neg={neg:?}");
    }
}

#[test]
fn process_message_create_intercepts_new_aliases_and_keeps_quiet_wrapups_in_inbox() {
    let dir = temp_dir("dispatch");
    let cfg = make_cfg(&dir);

    for (id, text, expected) in [
        ("20001", "任務", QuickCmd::Task),
        ("20002", "在嗎", QuickCmd::Status),
        ("20003", "額度", QuickCmd::Quota),
        ("20004", "!quota", QuickCmd::Quota),
        ("20005", "異常", QuickCmd::Alerts),
        ("20006", "fleet", QuickCmd::Alerts),
    ] {
        let msg = json::parse(&format!(
            r#"{{"id":"{id}","channel_id":"555666777","author":{{"id":"111222333","username":"syuan","bot":false}},"content":"{text}"}}"#
        ))
        .unwrap();
        match process_message_create(&cfg, &msg, "bot-99").unwrap() {
            MessageAction::QuickCmd(cmd, rec) => {
                assert_eq!(cmd, expected, "text={text}");
                assert_eq!(rec.id, id);
            }
            other => panic!("expected QuickCmd({expected:?}) for {text:?}, got {other:?}"),
        }
    }
    assert!(!cfg.inbox_file.exists(), "quick_cmd must not write inbox.jsonl");

    // Quiet wrap-ups / terse owner approvals MUST still enqueue into inbox.jsonl.
    for (id, text) in [("20010", "好"), ("20011", "ok"), ("20012", "收到")] {
        let msg = json::parse(&format!(
            r#"{{"id":"{id}","channel_id":"555666777","author":{{"id":"111222333","username":"syuan","bot":false}},"content":"{text}"}}"#
        ))
        .unwrap();
        match process_message_create(&cfg, &msg, "bot-99").unwrap() {
            MessageAction::Enqueued(rec) => {
                assert_eq!(rec.id, id);
                assert_eq!(rec.content, text);
            }
            other => panic!("must NOT swallow terse approval {text:?}, got {other:?}"),
        }
    }
    let inbox_raw = fs::read_to_string(&cfg.inbox_file).unwrap();
    assert_eq!(inbox_raw.lines().count(), 3);
    assert!(inbox_raw.contains("\"content\":\"好\""));
    assert!(inbox_raw.contains("\"content\":\"ok\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_quota_handles_fresh_stale_missing_empty_corrupt_symlink_and_redaction() {
    let dir = temp_dir("quota");
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();

    // Missing file fallback.
    let missing = render_quota_at(&dir.join("absent.txt"), now_s);
    assert!(missing.contains("額度"), "out={missing}");
    assert!(missing.contains("尚未建立"), "out={missing}");
    assert!(
        pure_reply_lint::lint_text(&missing, "quick_cmd_quota_missing").is_empty(),
        "lint failed: {missing}"
    );

    // Empty file fallback.
    let empty_path = dir.join("empty.txt");
    fs::write(&empty_path, "   \n\t ").unwrap();
    let empty_out = render_quota_at(&empty_path, now_s);
    assert!(empty_out.contains("為空"), "out={empty_out}");
    assert!(
        pure_reply_lint::lint_text(&empty_out, "quick_cmd_quota_empty").is_empty(),
        "lint failed: {empty_out}"
    );

    // Fresh cache (non-100% passes reply lint cleanly).
    let fresh_path = dir.join("fresh.txt");
    fs::write(&fresh_path, "Gemini 5h 77% · 7d 92%  │  Claude/GPT 5h 95% · 7d 78%\n").unwrap();
    let fresh_out = render_quota_at(&fresh_path, now_s);
    assert!(fresh_out.starts_with("額度："), "out={fresh_out}");
    assert!(fresh_out.contains("Gemini 5h 77%"), "out={fresh_out}");
    assert!(!fresh_out.contains("過期"), "fresh cache flagged stale: {fresh_out}");
    assert!(
        pure_reply_lint::lint_text(&fresh_out, "quick_cmd_quota_fresh").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&fresh_out, "quick_cmd_quota_fresh")
    );

    // Preserves verbatim 100% reading from cache.
    let full_path = dir.join("full.txt");
    fs::write(&full_path, "Claude/GPT 5h 100% · 7d 78%\n").unwrap();
    let full_out = render_quota_at(&full_path, now_s);
    assert!(full_out.contains("100%"), "quota percentage altered: {full_out}");

    // Stale cache (simulated via future now_s).
    let stale_out = render_quota_at(&fresh_path, now_s + QUOTA_STALE_SECS + 120.0);
    assert!(stale_out.contains("過期"), "expected stale warning: {stale_out}");
    assert!(stale_out.contains("小時前"), "expected age text: {stale_out}");
    assert!(
        pure_reply_lint::lint_text(&stale_out, "quick_cmd_quota_stale").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&stale_out, "quick_cmd_quota_stale")
    );

    // Redacts secrets and private/CGNAT IPv4s.
    let fake_sk = ["sk", "-quota0123456789abcdef01"].concat();
    let fake_cgnat = ["100", "64", "12", "34"].join(".");
    let fake_lan = ["192", "168", "1", "42"].join(".");
    let leaky = dir.join("leaky.txt");
    fs::write(
        &leaky,
        format!("quota key={fake_sk} host={fake_cgnat} lan={fake_lan}\n"),
    )
    .unwrap();
    let safe_out = render_quota_at(&leaky, now_s);
    assert!(!safe_out.contains(&fake_sk), "secret leaked: {safe_out}");
    assert!(!safe_out.contains(&fake_cgnat), "CGNAT IP leaked: {safe_out}");
    assert!(!safe_out.contains(&fake_lan), "LAN IP leaked: {safe_out}");
    assert!(safe_out.contains("[REDACTED"), "out={safe_out}");

    // Oversized file rejected safely.
    let big = dir.join("big.txt");
    fs::write(&big, "x".repeat(32 * 1024)).unwrap();
    let big_out = render_quota_at(&big, now_s);
    assert!(big_out.contains("讀取額度快取失敗"), "out={big_out}");

    // Dangling symlink rejected safely.
    #[cfg(unix)]
    {
        let sym = dir.join("dangling.txt");
        std::os::unix::fs::symlink(dir.join("nowhere.txt"), &sym).unwrap();
        let sym_out = render_quota_at(&sym, now_s);
        assert!(sym_out.contains("讀取額度快取失敗"), "out={sym_out}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_alerts_summarizes_patrol_state_and_tasks_cleanly() {
    let dir = temp_dir("alerts");
    let ledger = dir.join("tasks.jsonl");
    fs::write(
        &ledger,
        [
            r#"{"op":"add","id":"t1","title":"Open 1","status":"open","repo":"pure","ts":"2026-12-29T01:00:00Z"}"#,
            r#"{"op":"add","id":"t2","title":"Open 2","status":"open","repo":"pure","ts":"2026-12-29T01:01:00Z"}"#,
            r#"{"op":"add","id":"t3","title":"Back 1","status":"backlog","repo":"pure","ts":"2026-12-29T01:02:00Z"}"#,
            r#"{"op":"add","id":"t4","title":"Blk 1","status":"blocked_owner","repo":"pure","ts":"2026-12-29T01:03:00Z"}"#,
        ]
        .join("\n"),
    )
    .unwrap();

    // Missing patrol file -> no active alert + task counts.
    let out_missing = render_alerts_at(&dir.join("absent.json"), &ledger, 1_798_580_200.0);
    assert!(out_missing.contains("無異常紀錄"), "out={out_missing}");
    assert!(out_missing.contains("進行中 2｜排隊 1｜等你決定 1"), "out={out_missing}");
    assert!(
        pure_reply_lint::lint_text(&out_missing, "quick_cmd_alerts_missing").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out_missing, "quick_cmd_alerts_missing")
    );

    // Cleared patrol state (`sig: ""`).
    let patrol = dir.join("patrol-state.json");
    fs::write(&patrol, r#"{"sig":"","ts":0}"#).unwrap();
    let out_clear = render_alerts_at(&patrol, &ledger, 1_798_580_200.0);
    assert!(out_clear.contains("無未解除異常"), "out={out_clear}");
    assert!(
        pure_reply_lint::lint_text(&out_clear, "quick_cmd_alerts_clear").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out_clear, "quick_cmd_alerts_clear")
    );

    // Active alert with timestamp.
    fs::write(
        &patrol,
        r#"{"sig":"f9b2ed8862eab47aced1be028df82c4386de25b8","ts":1798580140.0}"#,
    )
    .unwrap();
    let out_active = render_alerts_at(&patrol, &ledger, 1_798_580_200.0);
    assert!(out_active.contains("有未解除異常"), "out={out_active}");
    assert!(out_active.contains("f9b2ed88"), "out={out_active}");
    assert!(out_active.contains("1 分鐘前"), "out={out_active}");
    assert!(out_active.contains("進行中 2"), "out={out_active}");
    assert!(!out_active.contains('|'), "unexpected pipe table in {out_active}");
    assert!(
        pure_reply_lint::lint_text(&out_active, "quick_cmd_alerts_active").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out_active, "quick_cmd_alerts_active")
    );

    // Corrupt JSON patrol state.
    fs::write(&patrol, "{not-json").unwrap();
    let out_corrupt = render_alerts_at(&patrol, &dir.join("no-ledger.jsonl"), 1_798_580_200.0);
    assert!(out_corrupt.contains("格式錯誤"), "out={out_corrupt}");
    assert!(out_corrupt.contains("帳本尚未建立"), "out={out_corrupt}");
    assert!(
        pure_reply_lint::lint_text(&out_corrupt, "quick_cmd_alerts_corrupt").is_empty(),
        "lint failed: {:?}",
        pure_reply_lint::lint_text(&out_corrupt, "quick_cmd_alerts_corrupt")
    );

    // Secret / private IP inside sig must be redacted.
    let fake_ip = ["10", "20", "30", "40"].join(".");
    fs::write(&patrol, format!(r#"{{"sig":"{fake_ip}","ts":0}}"#)).unwrap();
    let out_ip = render_alerts_at(&patrol, &ledger, 1_798_580_200.0);
    assert!(!out_ip.contains(&fake_ip), "IP leaked in {out_ip}");

    // Dispatcher routes all four commands hermetically.
    let quota = dir.join("quota.txt");
    fs::write(&quota, "Gemini 5h 80%").unwrap();
    fs::write(&patrol, r#"{"sig":"","ts":0}"#).unwrap();
    let mut health = HealthTelemetry::new(1000.0);
    health.state = "READY".to_string();
    let d_quota = render_quick_cmd_with_paths(QuickCmd::Quota, &health, &ledger, &quota, &patrol, 2000.0);
    let d_alerts = render_quick_cmd_with_paths(QuickCmd::Alerts, &health, &ledger, &quota, &patrol, 2000.0);
    assert!(d_quota.contains("Gemini 5h 80%"));
    assert!(d_alerts.contains("無未解除異常"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fsm_mark_received_and_promote_working_follow_v2_edges_and_guards() {
    let dir = temp_dir("fsm-edges");
    let cfg = make_cfg(&dir);

    // Edge (a): IDLE -> RECEIVED with idempotent event_id "msg:<id>:recv".
    assert!(mark_message_received_at(&cfg, "9001", 100.0).unwrap());
    assert_mode_0600(&cfg.state_snapshot_file);
    assert_mode_0600(&cfg.state_events_file);
    assert_mode_0600(&cfg.presence_file);

    let s1 = read_snapshot_or_default(&cfg.state_snapshot_file);
    assert_eq!(s1.state, ChatState::Received);
    assert_eq!(s1.prev_state, Some(ChatState::Idle));
    assert_eq!(s1.reason, "inbox");
    assert_eq!(s1.message_id, "9001");
    assert_eq!(s1.seq, 1);
    assert!(s1.seen_event_ids.iter().any(|e| e == "msg:9001:recv"));
    let p1 = read_presence_or_default(&cfg.presence_file);
    assert_eq!(p1.state, "working");
    assert_eq!(p1.discord_status, "online");

    // Negative: must NOT overwrite RECEIVED, empty id ignored, duplicate ignored.
    assert!(!mark_message_received_at(&cfg, "9002", 101.0).unwrap());
    assert!(!mark_message_received_at(&cfg, "   ", 101.5).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).seq, 1);

    // Edge (b): unread > 0 MUST NOT promote RECEIVED -> WORKING.
    assert!(!promote_received_to_working_at(&cfg, 1, 102.0).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).state, ChatState::Received);

    // Edge (b): unread == 0 promotes RECEIVED -> WORKING with idempotent "msg:9001:work".
    assert!(promote_received_to_working_at(&cfg, 0, 103.0).unwrap());
    let s2 = read_snapshot_or_default(&cfg.state_snapshot_file);
    assert_eq!(s2.state, ChatState::Working);
    assert_eq!(s2.prev_state, Some(ChatState::Received));
    assert_eq!(s2.reason, "processing");
    assert_eq!(s2.message_id, "9001");
    assert_eq!(s2.seq, 2);
    assert!(s2.seen_event_ids.iter().any(|e| e == "msg:9001:work"));

    // Negative: mark_received MUST NOT overwrite WORKING.
    assert!(!mark_message_received_at(&cfg, "9003", 104.0).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).state, ChatState::Working);

    // Negative: promote_received_to_working is no-op when already WORKING.
    assert!(!promote_received_to_working_at(&cfg, 0, 104.5).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).seq, 2);

    // Edge (c): own-bot echo settle transitions WORKING -> DONE -> IDLE.
    assert!(settle_state_on_send_at(&cfg, 105.0).unwrap());
    let s3 = read_snapshot_or_default(&cfg.state_snapshot_file);
    assert_eq!(s3.state, ChatState::Idle);
    assert_eq!(s3.prev_state, Some(ChatState::Done));
    let p3 = read_presence_or_default(&cfg.presence_file);
    assert_eq!(p3.state, "done");
    assert_eq!(p3.text, PRESENCE_DEFAULT_TEXT);

    // Idempotent settle repeat is a no-op.
    assert!(!settle_state_on_send_at(&cfg, 106.0).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).seq, s3.seq);

    // Duplicate recv event_id is a no-op even after returning to IDLE.
    assert!(!mark_message_received_at(&cfg, "9001", 107.0).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).state, ChatState::Idle);

    // DONE -> RECEIVED legal edge works.
    let done_snap = ChatSnapshot {
        state: ChatState::Done,
        seq: 10,
        ..ChatSnapshot::default()
    };
    save_snapshot_atomic(&cfg.state_snapshot_file, &done_snap).unwrap();
    assert!(mark_message_received_at(&cfg, "9010", 110.0).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).state, ChatState::Received);
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).prev_state, Some(ChatState::Done));

    // Never overwrite WARN or NEED_INPUT.
    for preserved in [ChatState::Warn, ChatState::NeedInput] {
        let st = ChatSnapshot {
            state: preserved,
            seq: 20,
            ..ChatSnapshot::default()
        };
        save_snapshot_atomic(&cfg.state_snapshot_file, &st).unwrap();
        assert!(!mark_message_received_at(&cfg, "9099", 120.0).unwrap());
        assert!(!promote_received_to_working_at(&cfg, 0, 121.0).unwrap());
        assert!(!settle_state_on_send_at(&cfg, 122.0).unwrap());
        assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).state, preserved);
    }

    // Never settle WORKING when active_tasks is non-empty.
    let mut tasks = BTreeMap::new();
    tasks.insert(
        "t-busy".to_string(),
        TaskEntry {
            state: ChatState::Working,
            reason: "build".to_string(),
            ts: 130.0,
            message_id: String::new(),
        },
    );
    let busy = ChatSnapshot {
        state: ChatState::Working,
        active_tasks: tasks,
        seq: 30,
        ..ChatSnapshot::default()
    };
    save_snapshot_atomic(&cfg.state_snapshot_file, &busy).unwrap();
    assert!(!settle_state_on_send_at(&cfg, 131.0).unwrap());
    assert_eq!(read_snapshot_or_default(&cfg.state_snapshot_file).state, ChatState::Working);

    // Event log contains valid expected transitions.
    let ev_raw = fs::read_to_string(&cfg.state_events_file).unwrap();
    assert!(ev_raw.contains("\"event_id\":\"msg:9001:recv\""));
    assert!(ev_raw.contains("\"event_id\":\"msg:9001:work\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fsm_transitions_surface_storage_errors_instead_of_swallowing() {
    let dir = temp_dir("fsm-err");
    let cfg = make_cfg(&dir);
    // Point the lock path at an existing directory so FileLock::acquire fails loudly.
    fs::create_dir_all(pure_discord::lock::lock_path_for(&cfg.state_snapshot_file)).unwrap();

    assert!(mark_message_received_at(&cfg, "err-1", 100.0).is_err());
    assert!(promote_received_to_working_at(&cfg, 0, 100.0).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sync_presence_op3_pushes_on_change_dedups_and_respects_deaf_override() {
    let dir = temp_dir("op3");
    let cfg = make_cfg(&dir);
    apply_status_at(&cfg, "working", "turn", 200.0).unwrap();

    let mut sig: Option<(String, String)> = None;
    let mut sent: Vec<String> = Vec::new();

    // First push sends OP 3 with working presence.
    assert!(sync_presence_op3_if_changed(&cfg, None, &mut sig, |p| {
        sent.push(p.to_string());
        Ok(())
    })
    .unwrap());
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains("施工中"), "payload={}", sent[0]);

    // Repeat with same presence is deduplicated.
    assert!(!sync_presence_op3_if_changed(&cfg, None, &mut sig, |p| {
        sent.push(p.to_string());
        Ok(())
    })
    .unwrap());
    assert_eq!(sent.len(), 1);

    // Active deaf override wins over base presence.
    let deaf_ov = PresenceState {
        state: "warn".to_string(),
        discord_status: "dnd".to_string(),
        text: "監聽中斷｜未讀 1 則（30s）".to_string(),
        ts: 205.0,
    };
    assert!(sync_presence_op3_if_changed(&cfg, Some(&deaf_ov), &mut sig, |p| {
        sent.push(p.to_string());
        Ok(())
    })
    .unwrap());
    assert_eq!(sent.len(), 2);
    assert!(sent[1].contains("\"status\":\"dnd\""), "payload={}", sent[1]);
    assert!(sent[1].contains("監聽中斷"), "payload={}", sent[1]);

    // Settle back to done while deaf override is still active MUST keep dnd (no revert to online!).
    assert!(settle_state_on_send_at(&cfg, 210.0).unwrap());
    assert!(!sync_presence_op3_if_changed(&cfg, Some(&deaf_ov), &mut sig, |p| {
        sent.push(p.to_string());
        Ok(())
    })
    .unwrap());
    assert_eq!(sent.len(), 2);

    // Once deaf override clears, pushes done/online immediately.
    assert!(sync_presence_op3_if_changed(&cfg, None, &mut sig, |p| {
        sent.push(p.to_string());
        Ok(())
    })
    .unwrap());
    assert_eq!(sent.len(), 3);
    assert!(sent[2].contains(PRESENCE_DEFAULT_TEXT), "payload={}", sent[2]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn silence_guard_filters_inbox_and_processing_reasons() {
    let inbox_snap = ChatSnapshot {
        state: ChatState::Received,
        reason: "inbox".to_string(),
        message_id: "5001".to_string(),
        ts: 100.0,
        seq: 1,
        ..ChatSnapshot::default()
    };
    assert_eq!(
        pure_discord::daemon::compose_silence_nudge(&inbox_snap),
        None,
        "raw 'inbox' reason must not emit English filler"
    );

    let proc_snap = ChatSnapshot {
        state: ChatState::Working,
        reason: "processing".to_string(),
        message_id: "5001".to_string(),
        ts: 101.0,
        seq: 2,
        ..ChatSnapshot::default()
    };
    assert_eq!(
        pure_discord::daemon::compose_silence_nudge(&proc_snap),
        None,
        "raw 'processing' reason must not emit English filler"
    );

    let real_snap = ChatSnapshot {
        state: ChatState::Working,
        reason: "修部署管線".to_string(),
        message_id: "5002".to_string(),
        ts: 102.0,
        seq: 3,
        ..ChatSnapshot::default()
    };
    let nudge = pure_discord::daemon::compose_silence_nudge(&real_snap).unwrap();
    assert!(nudge.contains("修部署管線"), "nudge={nudge}");
}

#[test]
fn non_settling_bot_echo_set_tracks_and_consumes_once() {
    use pure_discord::daemon::{
        consume_non_settling_bot_echo, record_non_settling_echo, take_non_settling_echo,
    };

    assert!(!take_non_settling_echo(""));
    assert!(!consume_non_settling_bot_echo(Some("unknown-bot-1"), Some("unknown-ref-1")));

    // Standalone deaf-alert echo matched via bot message ID.
    record_non_settling_echo("deaf-alert-bot-101");
    assert!(consume_non_settling_bot_echo(Some("deaf-alert-bot-101"), None));
    assert!(!consume_non_settling_bot_echo(Some("deaf-alert-bot-101"), None));

    // Silence-guard reply echo matched via message_reference ID.
    record_non_settling_echo("silence-ref-202");
    assert!(consume_non_settling_bot_echo(Some("brand-new-bot-id"), Some("silence-ref-202")));
    assert!(!consume_non_settling_bot_echo(Some("another-bot-id"), Some("silence-ref-202")));

    // quick_cmd echo is also suppressed via consume_non_settling_bot_echo.
    pure_discord::quick_cmd::record_quick_cmd_echo("qcmd-ref-303");
    assert!(consume_non_settling_bot_echo(Some("qcmd-bot-id"), Some("qcmd-ref-303")));
    assert!(!consume_non_settling_bot_echo(Some("qcmd-bot-id"), Some("qcmd-ref-303")));

    // Bounded ring buffer evicts oldest beyond cap (64).
    for i in 0..70 {
        record_non_settling_echo(&format!("ns-cap-{i}"));
    }
    for i in 0..6 {
        assert!(
            !take_non_settling_echo(&format!("ns-cap-{i}")),
            "oldest ns-cap-{i} should be evicted"
        );
    }
    for i in 6..70 {
        assert!(
            take_non_settling_echo(&format!("ns-cap-{i}")),
            "ns-cap-{i} should remain"
        );
    }
}

#[test]
fn bot_echo_settle_guards_against_stale_reply_and_new_unread() {
    use pure_discord::store::{settle_state_on_bot_echo_at, should_settle_on_bot_echo};

    let dir = temp_dir("echo-race");
    let cfg = make_cfg(&dir);

    // Newly arrived msg-2 is RECEIVED with unread=0.
    assert!(mark_message_received_at(&cfg, "msg-2", 200.0).unwrap());
    let snap_m2 = read_snapshot_or_default(&cfg.state_snapshot_file);

    // Stale reply echo referencing msg-1 MUST NOT settle msg-2.
    assert!(!should_settle_on_bot_echo(&snap_m2, Some("msg-1"), 0));
    assert!(!settle_state_on_bot_echo_at(&cfg, Some("msg-1"), 0, 201.0).unwrap());
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Received
    );

    // New unread message waiting in inbox while RECEIVED MUST NOT settle.
    assert!(!should_settle_on_bot_echo(&snap_m2, Some("msg-2"), 1));
    assert!(!should_settle_on_bot_echo(&snap_m2, None, 1));
    assert!(!settle_state_on_bot_echo_at(&cfg, Some("msg-2"), 1, 202.0).unwrap());
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Received
    );

    // Matching reply echo with unread=0 settles cleanly to IDLE.
    assert!(should_settle_on_bot_echo(&snap_m2, Some("msg-2"), 0));
    assert!(settle_state_on_bot_echo_at(&cfg, Some("msg-2"), 0, 203.0).unwrap());
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );

    // Standalone reply (ref_id=None) with WORKING and matching/empty unread settles cleanly.
    assert!(mark_message_received_at(&cfg, "msg-3", 210.0).unwrap());
    assert!(promote_received_to_working_at(&cfg, 0, 211.0).unwrap());
    assert!(!settle_state_on_bot_echo_at(&cfg, Some("msg-2"), 0, 212.0).unwrap());
    assert!(settle_state_on_bot_echo_at(&cfg, None, 0, 213.0).unwrap());
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alerts_bounds_redacted_sig_and_quota_redacts_link_local_and_ping_alias() {
    // !ping alias maps to Status.
    assert_eq!(parse_quick_cmd("!ping"), Some(QuickCmd::Status));
    assert_eq!(parse_quick_cmd("!PING"), Some(QuickCmd::Status));

    let dir = temp_dir("p2-polish");
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();

    // Link-local 169.254.0.0/16 must be redacted in quota output.
    let meta_ip = ["169", "254", "169", "254"].join(".");
    let quota = dir.join("quota.txt");
    fs::write(&quota, format!("usage endpoint={meta_ip} ok\n")).unwrap();
    let q_out = render_quota_at(&quota, now_s);
    assert!(!q_out.contains(&meta_ip), "link-local IP leaked: {q_out}");
    assert!(q_out.contains("[REDACTED_IP]"), "q_out={q_out}");

    // Huge secret-bearing sig must collapse to bounded "[REDACTED]".
    let fake_sk = ["sk", "-huge0123456789abcdef0123"].concat();
    let huge_sig = format!("{} {fake_sk}", "a".repeat(2000));
    let patrol = dir.join("patrol-state.json");
    fs::write(&patrol, format!(r#"{{"sig":"{huge_sig}","ts":0}}"#)).unwrap();
    let a_out = render_alerts_at(&patrol, &dir.join("absent.jsonl"), now_s);
    assert!(!a_out.contains(&fake_sk), "secret leaked: {a_out}");
    assert!(a_out.contains("代號 [REDACTED]"), "expected collapsed marker: {a_out}");
    assert!(a_out.chars().count() < 120, "unbounded sig output len={}: {a_out}", a_out.chars().count());

    let _ = fs::remove_dir_all(&dir);
}
