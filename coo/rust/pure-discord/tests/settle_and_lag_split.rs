use pure_common::json::{self, JsonValue};
use pure_discord::config::Config;
use pure_discord::crypto::compute_ws_accept;
use pure_discord::daemon::{
    COMPACT_NEEDED_FLAG_FILE, DEFAULT_NO_SETTLE_GUARD_SECS, DEFAULT_THINKING_BURST_DEDUP_SECS,
    DaemonOptions, HEALTH_REPLY_LAG_BURST_GAP_S, HealthTelemetry, LagObservation, ReplyLagTracker,
    clear_no_settle_window, clear_thinking_seen_for_message, evaluate_health_with_listener,
    execute_instant_auto_react_at, has_recent_pending_thinking, is_no_settle_active,
    mark_no_settle_window, maybe_write_compact_needed_flag, record_auto_intake_reaction,
    run_daemon_loop, save_pending_seen, take_auto_intake_reaction, update_pending_seen_status,
    write_health_telemetry, write_typing_stop_signal,
};
use pure_discord::discord::{
    DiscordError, HttpMethod, HttpResponse, HttpTransport, SecretToken, send_message_chunks_opts,
};
use pure_discord::store::{
    PRESENCE_DEFAULT_TEXT, PresenceState, SettleOutcome, apply_status_at,
    mark_message_received_at, read_presence_or_default, read_snapshot_or_default,
    save_snapshot_atomic, settle_state_for_bot_echo_at, settle_state_for_send_at,
    settle_state_on_bot_echo_at,
};
use pure_discord::ws::{WsFrame, WsOpcode, decode_frame, encode_server_frame};
use pure_fsm::{ChatSnapshot, ChatState, TaskEntry};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pure-discord-evo2-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_cfg(dir: &Path) -> Config {
    let mut cfg = Config::with_channel_id(dir, "555666777".to_string());
    cfg.owner_user_id = "111222333".to_string();
    cfg.allowed_user_ids.insert("111222333".to_string());
    cfg
}

fn fake_token() -> SecretToken {
    let raw = [
        "MTIzNDU2Nzg5MDEyMzQ1Njc4",
        "GhIjKl",
        "MnOpQrStUvWxYz0123456789",
    ]
    .join(".");
    SecretToken::new(raw).unwrap()
}

type HttpCall = (HttpMethod, String, Option<String>);

#[derive(Clone, Default)]
struct MockHttp {
    calls: Arc<Mutex<Vec<HttpCall>>>,
    next_id: Arc<AtomicU64>,
}

impl MockHttp {
    fn calls(&self) -> Vec<HttpCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl HttpTransport for MockHttp {
    fn request(
        &self,
        method: HttpMethod,
        url: &str,
        _token: &SecretToken,
        json_body: Option<&str>,
        _timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        self.calls
            .lock()
            .unwrap()
            .push((method, url.to_string(), json_body.map(str::to_string)));
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 9000;
        let body = if method == HttpMethod::Post && url.ends_with("/messages") {
            format!(
                "{{\"id\":\"{id}\",\"timestamp\":\"2027-01-02T07:00:00Z\",\"author\":{{\"id\":\"999\",\"username\":\"Chief\",\"bot\":true}}}}"
            )
        } else {
            "{}".to_string()
        };
        Ok(HttpResponse::simple(200, body))
    }
}

/// Simulates the real production race where Discord's WebSocket Gateway pushes
/// the own-bot `MESSAGE_CREATE` echo (settling `WORKING -> IDLE`) BEFORE the
/// HTTP POST response returns to `pure-discord send`.
struct EchoRaceTransport {
    cfg: Config,
    ref_id: Option<String>,
    echo_ts: f64,
    settled_by_echo: Arc<AtomicBool>,
}

impl HttpTransport for EchoRaceTransport {
    fn request(
        &self,
        _method: HttpMethod,
        _url: &str,
        _token: &SecretToken,
        _json_body: Option<&str>,
        _timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let did_echo_settle =
            settle_state_on_bot_echo_at(&self.cfg, self.ref_id.as_deref(), 0, self.echo_ts)
                .unwrap();
        self.settled_by_echo.store(did_echo_settle, Ordering::SeqCst);
        Ok(HttpResponse::simple(
            200,
            r#"{"id":"9501","timestamp":"2027-01-02T07:00:01Z","author":{"id":"999","username":"Chief","bot":true}}"#,
        ))
    }
}

#[test]
fn send_auto_settles_from_idle_received_done_and_working_including_echo_race() {
    let td = TempDir::new("send-settle-all");
    let cfg = make_cfg(td.path());
    let tok = fake_token();
    let http = MockHttp::default();

    // (a) Quick reply when FSM is ALREADY IDLE (with drifted presence.json) -> settled: true, seq unchanged, presence healed!
    let idle_snap = ChatSnapshot {
        state: ChatState::Idle,
        seq: 4,
        ts: 100.0,
        ..ChatSnapshot::default()
    };
    save_snapshot_atomic(&cfg.state_snapshot_file, &idle_snap).unwrap();
    let drifted_pres = PresenceState {
        state: "working".to_string(),
        discord_status: "online".to_string(),
        text: "施工中｜背景任務".to_string(),
        ts: 99.0,
    };
    fs::write(&cfg.presence_file, format!("{}\n", drifted_pres.to_json())).unwrap();

    let res_idle =
        send_message_chunks_opts(&cfg, &tok, &http, "ok", Some("1001"), 105.0, true).unwrap();
    assert!(
        res_idle.settled,
        "normal send while IDLE must report settled=true, json={}",
        res_idle.to_json()
    );
    assert!(res_idle.to_json().contains("\"settled\":true"));
    let snap_after_idle = read_snapshot_or_default(&cfg.state_snapshot_file);
    assert_eq!(snap_after_idle.state, ChatState::Idle);
    assert_eq!(snap_after_idle.seq, 4, "already-IDLE send must not bump seq");
    let pres_after_idle = read_presence_or_default(&cfg.presence_file);
    assert_eq!(pres_after_idle.state, "done");
    assert_eq!(pres_after_idle.text, PRESENCE_DEFAULT_TEXT);

    // (b) Live daemon echo race: WORKING settled to IDLE by Gateway echo BEFORE HTTP 200 returns -> settled: true!
    apply_status_at(&cfg, "working", "echo race", 200.0).unwrap();
    let echo_flag = Arc::new(AtomicBool::new(false));
    let race_http = EchoRaceTransport {
        cfg: cfg.clone(),
        ref_id: None,
        echo_ts: 201.0,
        settled_by_echo: Arc::clone(&echo_flag),
    };
    let res_race =
        send_message_chunks_opts(&cfg, &tok, &race_http, "replied", Some("1002"), 201.2, true)
            .unwrap();
    assert!(echo_flag.load(Ordering::SeqCst), "mock echo must have won the lock race");
    assert!(
        res_race.settled,
        "send must still report settled=true when daemon echo already transitioned WORKING->IDLE"
    );
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );

    // (c) Direct WORKING -> DONE -> IDLE transition without race -> settled: true.
    apply_status_at(&cfg, "working", "direct work", 300.0).unwrap();
    let res_work =
        send_message_chunks_opts(&cfg, &tok, &http, "done", Some("1003"), 305.0, true).unwrap();
    assert!(res_work.settled);
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );

    // (d) RECEIVED -> IDLE transition -> settled: true.
    assert!(mark_message_received_at(&cfg, "1004", 400.0).unwrap());
    let res_recv =
        send_message_chunks_opts(&cfg, &tok, &http, "quick reply", Some("1004"), 402.0, true)
            .unwrap();
    assert!(res_recv.settled);
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );

    // (e) Unsettled DONE -> IDLE transition -> settled: true.
    let done_snap = ChatSnapshot {
        state: ChatState::Done,
        prev_state: Some(ChatState::Working),
        seq: 20,
        ts: 500.0,
        ..ChatSnapshot::default()
    };
    save_snapshot_atomic(&cfg.state_snapshot_file, &done_snap).unwrap();
    assert_eq!(
        settle_state_for_send_at(&cfg, 501.0).unwrap(),
        SettleOutcome::Transitioned
    );
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );
    assert_eq!(
        settle_state_for_send_at(&cfg, 502.0).unwrap(),
        SettleOutcome::AlreadyIdle
    );

    // (f) Negative: --no-settle preserves WORKING and returns settled: false.
    apply_status_at(&cfg, "working", "long task", 600.0).unwrap();
    let res_ns = send_message_chunks_opts(
        &cfg,
        &tok,
        &http,
        "ack starting",
        Some("1005"),
        602.0,
        false,
    )
    .unwrap();
    assert!(!res_ns.settled);
    assert!(res_ns.to_json().contains("\"settled\":false"));
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Working
    );

    // (g) Negative: non-empty active_tasks preserves WORKING -> settled: false.
    let mut tasks = BTreeMap::new();
    tasks.insert(
        "job-1".to_string(),
        TaskEntry {
            state: ChatState::Working,
            reason: "build".to_string(),
            ts: 700.0,
            message_id: String::new(),
        },
    );
    let busy_snap = ChatSnapshot {
        state: ChatState::Working,
        active_tasks: tasks,
        seq: 30,
        ts: 700.0,
        ..ChatSnapshot::default()
    };
    save_snapshot_atomic(&cfg.state_snapshot_file, &busy_snap).unwrap();
    assert_eq!(
        settle_state_for_send_at(&cfg, 701.0).unwrap(),
        SettleOutcome::Preserved(ChatState::Working)
    );
    let res_busy =
        send_message_chunks_opts(&cfg, &tok, &http, "update", Some("1006"), 702.0, true).unwrap();
    assert!(!res_busy.settled);

    // (h) Negative: WARN and NEED_INPUT stay preserved -> settled: false.
    for preserved in [ChatState::Warn, ChatState::NeedInput] {
        let p_snap = ChatSnapshot {
            state: preserved,
            seq: 40,
            ts: 800.0,
            ..ChatSnapshot::default()
        };
        save_snapshot_atomic(&cfg.state_snapshot_file, &p_snap).unwrap();
        assert_eq!(
            settle_state_for_send_at(&cfg, 801.0).unwrap(),
            SettleOutcome::Preserved(preserved)
        );
        let r = send_message_chunks_opts(&cfg, &tok, &http, "note", None, 802.0, true).unwrap();
        assert!(!r.settled, "state {preserved} must not report settled=true");
        assert_eq!(
            read_snapshot_or_default(&cfg.state_snapshot_file).state,
            preserved
        );
    }
}

#[test]
fn no_settle_guard_clear_and_thinking_reaction_handling() {
    let td = TempDir::new("guard-thinking");
    let cfg = make_cfg(td.path());
    let tok = fake_token();
    let http = MockHttp::default();
    let pfile = cfg.data_dir.join("pending-seen.json");

    // 1. mark_no_settle_window -> active, clear_no_settle_window -> immediately inactive.
    mark_no_settle_window(&cfg.data_dir, DEFAULT_NO_SETTLE_GUARD_SECS, 1000.0);
    assert!(is_no_settle_active(&cfg.data_dir, 1003.0));
    clear_no_settle_window(&cfg.data_dir);
    assert!(!is_no_settle_active(&cfg.data_dir, 1003.0));
    // Clearing when absent is an idempotent no-op.
    clear_no_settle_window(&cfg.data_dir);
    assert!(!is_no_settle_active(&cfg.data_dir, 1003.0));

    // 2. clear_thinking_seen_for_message removes ONLY 💭 on target message, keeping ⚙️ and other messages.
    save_pending_seen(&pfile, "2001", "💭", 1000.0).unwrap();
    save_pending_seen(&pfile, "2002", "⚙️", 1001.0).unwrap();
    save_pending_seen(&pfile, "2003", "🖼️", 1002.0).unwrap();

    // Must NOT clear ⚙️ when invoked on 2002.
    assert!(!clear_thinking_seen_for_message(&cfg, &tok, &http, "2002", 1005.0).unwrap());
    assert!(http.calls().is_empty(), "must not DELETE ⚙️ gear on --no-settle");

    // Must NOT clear 🖼️ media receipt when invoked on 2003.
    assert!(!clear_thinking_seen_for_message(&cfg, &tok, &http, "2003", 1005.0).unwrap());
    assert!(http.calls().is_empty());

    // MUST clear 💭 on 2001 while keeping 2002 (⚙️) and 2003 (🖼️) in pending-seen.json!
    assert!(clear_thinking_seen_for_message(&cfg, &tok, &http, "2001", 1006.0).unwrap());
    let calls1 = http.calls();
    assert_eq!(calls1.len(), 1);
    assert_eq!(calls1[0].0, HttpMethod::Delete);
    assert!(calls1[0].1.contains("/messages/2001/reactions/%F0%9F%92%AD/@me"));
    let raw_after = fs::read_to_string(&pfile).unwrap();
    assert!(!raw_after.contains("\"2001\""));
    assert!(raw_after.contains("\"2002\""));
    assert!(raw_after.contains("\"2003\""));

    // 3. Normal done settles remaining ⚙️ without deleting 🖼️.
    let cleared = update_pending_seen_status(&cfg, &tok, &http, "done", 1010.0).unwrap();
    assert_eq!(cleared, 1);
    assert!(!pfile.exists());
    let calls2 = http.calls();
    assert_eq!(calls2.len(), 2);
    assert!(calls2[1].1.contains("/messages/2002/reactions/%E2%9A%99%EF%B8%8F/@me"));
}

#[test]
fn reply_lag_tracker_splits_fast_ack_from_long_work_turn_and_keeps_health_pass() {
    let td = TempDir::new("lag-split-pass");
    let cfg = make_cfg(td.path());
    let now = 2_000_000.0;
    let mut tracker = ReplyLagTracker::default();
    let mut h = HealthTelemetry::new(now - 1000.0);
    h.state = "READY".to_string();
    h.last_ack_ts = Some(now - 5.0);
    h.heartbeat_ms = Some(120);
    h.session_active = true;

    let mut last_flag = None;
    for i in 0..5 {
        let base = 1000.0 + (i as f64) * 300.0;
        let mid = format!("M{i}");
        tracker.on_user_msg(&mid, base);

        // 1. Immediate 2.0s --no-settle ack -> records 2.0s interactive reply_lag.
        let obs_ack = tracker.on_bot_reply(Some(&mid), true, base + 2.0);
        assert_eq!(
            obs_ack,
            LagObservation {
                reply_lag_s: Some(2.0),
                work_turn_s: None,
            }
        );
        h.record_reply_lag(obs_ack.reply_lag_s.unwrap());

        // 2. Mid-task --no-settle progress report at +60s -> neither reply_lag nor work_turn.
        let obs_prog = tracker.on_bot_reply(Some(&mid), true, base + 60.0);
        assert_eq!(obs_prog, LagObservation::default());

        // 3. Final settling completion report at +180s (alternate explicit ref and unreferenced None).
        let final_ref = if i % 2 == 0 { Some(mid.as_str()) } else { None };
        let obs_done = tracker.on_bot_reply(final_ref, false, base + 180.0);
        assert_eq!(
            obs_done,
            LagObservation {
                reply_lag_s: None,
                work_turn_s: Some(180.0),
            },
            "180s completion report must NOT poison reply_lag_s (turn {i})"
        );
        h.record_work_turn(obs_done.work_turn_s.unwrap());
    }

    assert_eq!(h.reply_lag_samples, vec![2.0, 2.0, 2.0, 2.0, 2.0]);
    assert_eq!(h.work_turn_samples, vec![180.0, 180.0, 180.0, 180.0, 180.0]);

    write_health_telemetry(&cfg.health_file, &h).unwrap();
    let wrote_flag = maybe_write_compact_needed_flag(
        &cfg.data_dir,
        now,
        &h.reply_lag_samples,
        h.heartbeat_ms,
        &mut last_flag,
    )
    .unwrap();
    assert!(!wrote_flag, "fast acks + long work turns must not trigger compact flag");
    assert!(!cfg.data_dir.join(COMPACT_NEEDED_FLAG_FILE).exists());

    let report = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
    assert!(report.ok);
    assert!(report.reasons.is_empty(), "reasons={:?}", report.reasons);
    assert_eq!(report.reply_lag_count, 5);
    assert_eq!(report.reply_lag_p50_s, Some(2.0));
    assert_eq!(report.reply_lag_p95_s, Some(2.0));
    assert_eq!(report.last_work_turn_s, Some(180.0));
    assert_eq!(report.work_turn_count, 5);
    assert_eq!(report.work_turn_p50_s, Some(180.0));
    assert_eq!(report.work_turn_p95_s, Some(180.0));

    let j_str = report.to_json();
    let j = json::parse(&j_str).unwrap();
    let obj = j.as_object().unwrap();
    assert_eq!(obj.get("status").and_then(JsonValue::as_str), Some("PASS"));
    for required_key in [
        "ok",
        "status",
        "reasons",
        "state",
        "listener_alive",
        "deaf",
        "last_reply_lag_s",
        "reply_lag_count",
        "reply_lag_p50_s",
        "reply_lag_p95_s",
        "last_work_turn_s",
        "work_turn_count",
        "work_turn_p50_s",
        "work_turn_p95_s",
    ] {
        assert!(obj.contains_key(required_key), "missing key {required_key} in {j_str}");
    }
    let human = report.format_human();
    assert!(human.starts_with("[PASS]"), "human={human}");
    assert!(human.contains("reply_lag=2.0s"), "human={human}");
    assert!(human.contains("work_turn="), "human={human}");
}

#[test]
fn reply_lag_tracker_fail_closed_on_genuine_slow_first_response() {
    let td = TempDir::new("lag-slow-neg");
    let cfg = make_cfg(td.path());
    let now = 2_000_000.0;
    let mut tracker = ReplyLagTracker::default();
    let mut h = HealthTelemetry::new(now - 500.0);
    h.state = "READY".to_string();
    h.last_ack_ts = Some(now - 5.0);
    h.heartbeat_ms = Some(150);
    h.session_active = true;

    // 3 genuine slow first responses (20s unacked — mix of normal reply and --no-settle slow first ack).
    for (i, is_no_settle) in [(0, false), (1, true), (2, false)] {
        let base = 100.0 + (i as f64) * 100.0;
        let mid = format!("S{i}");
        tracker.on_user_msg(&mid, base);
        let obs = tracker.on_bot_reply(Some(&mid), is_no_settle, base + 20.0);
        assert_eq!(obs.reply_lag_s, Some(20.0));
        h.record_reply_lag(obs.reply_lag_s.unwrap());
    }

    write_health_telemetry(&cfg.health_file, &h).unwrap();
    let report = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
    assert!(report.ok);
    assert!(
        report.reasons.iter().any(|r| r.contains("slow_reply_lag")),
        "genuine 20s first replies MUST trigger WARN slow_reply_lag: {:?}",
        report.reasons
    );
    assert!(report.to_json().contains("\"status\":\"WARN\""));

    let mut last_flag = None;
    assert!(
        maybe_write_compact_needed_flag(
            &cfg.data_dir,
            now,
            &h.reply_lag_samples,
            h.heartbeat_ms,
            &mut last_flag,
        )
        .unwrap()
    );
    assert!(cfg.data_dir.join(COMPACT_NEEDED_FLAG_FILE).exists());

    // Follow-up owner message arriving WHILE WORKING must still be measured accurately on its first reply.
    let mut t2 = ReplyLagTracker::default();
    t2.on_user_msg("W1", 1000.0);
    assert_eq!(
        t2.on_bot_reply(Some("W1"), true, 1002.0).reply_lag_s,
        Some(2.0)
    );
    t2.on_user_msg("W2", 1050.0);
    let obs_w2 = t2.on_bot_reply(Some("W2"), true, 1070.0);
    assert_eq!(obs_w2.reply_lag_s, Some(20.0));
    let obs_w1_done = t2.on_bot_reply(Some("W1"), false, 1180.0);
    assert_eq!(obs_w1_done.reply_lag_s, None);
    assert_eq!(obs_w1_done.work_turn_s, Some(180.0));

    // Impatient user nudge after 25s silence (> BURST_GAP) must NOT mask genuine 27s slowness!
    let mut t3 = ReplyLagTracker::default();
    t3.on_user_msg("N1", 2000.0);
    t3.on_user_msg("N2", 2000.0 + HEALTH_REPLY_LAG_BURST_GAP_S + 10.0);
    let obs_nudge = t3.on_bot_reply(None, false, 2000.0 + HEALTH_REPLY_LAG_BURST_GAP_S + 12.0);
    assert_eq!(
        obs_nudge.reply_lag_s,
        Some(HEALTH_REPLY_LAG_BURST_GAP_S + 12.0),
        "nudge after long silence must not hide genuine slow lag"
    );
    assert!(t3.pending_unacked.is_empty());
}

#[test]
fn reply_lag_tracker_coalesces_owner_burst_without_orphan_cascade() {
    let mut tracker = ReplyLagTracker::default();

    // Turn 1: 3-bubble burst answered by a single --reply-to M3 -> 3.0s lag, 0 orphans left!
    tracker.on_user_msg("B1", 100.0);
    tracker.on_user_msg("B2", 103.0);
    tracker.on_user_msg("B3", 106.0);
    let obs1 = tracker.on_bot_reply(Some("B3"), false, 109.0);
    assert_eq!(obs1.reply_lag_s, Some(3.0));
    assert!(
        tracker.pending_unacked.is_empty(),
        "preceding burst bubbles must be absorbed to prevent 200s orphan cascade"
    );

    // Turn 2 (3 minutes later): 2-bubble burst answered by unreferenced reply -> 3.0s (NOT 194s!).
    tracker.on_user_msg("B4", 290.0);
    tracker.on_user_msg("B5", 294.0);
    let obs2 = tracker.on_bot_reply(None, false, 297.0);
    assert_eq!(obs2.reply_lag_s, Some(3.0));
    assert!(tracker.pending_unacked.is_empty());

    // Turn 3: 2-chunk reply (Chunk 0 references B6, Chunk 1 has ref=None 0.2s later).
    tracker.on_user_msg("B6", 350.0);
    assert_eq!(tracker.on_bot_reply(Some("B6"), false, 352.0).reply_lag_s, Some(2.0));
    assert_eq!(tracker.on_bot_reply(None, false, 352.2), LagObservation::default());

    // Non-burst older unanswered message (> BURST_GAP apart) is NOT absorbed when replying to newer msg.
    tracker.on_user_msg("OLD", 400.0);
    tracker.on_user_msg("NEW", 440.0);
    assert_eq!(
        tracker.on_bot_reply(Some("NEW"), false, 442.0).reply_lag_s,
        Some(2.0)
    );
    assert_eq!(tracker.pending_unacked.len(), 1);
    assert_eq!(tracker.pending_unacked[0].id, "OLD");

    // Replying explicitly to earlier message preserves later message.
    let mut t_order = ReplyLagTracker::default();
    t_order.on_user_msg("M1", 500.0);
    t_order.on_user_msg("M2", 507.5);
    assert_eq!(
        t_order.on_bot_reply(Some("M1"), false, 508.3).reply_lag_s,
        Some(8.3)
    );
    assert_eq!(t_order.pending_unacked.len(), 1);
    assert_eq!(t_order.pending_unacked[0].id, "M2");

    // Burst --no-settle ack referencing latest bubble (B2) followed by completion report referencing earlier bubble (B1).
    let mut t_burst_work = ReplyLagTracker::default();
    t_burst_work.on_user_msg("BW1", 600.0);
    t_burst_work.on_user_msg("BW2", 603.0);
    assert_eq!(
        t_burst_work.on_bot_reply(Some("BW2"), true, 605.0),
        LagObservation {
            reply_lag_s: Some(2.0),
            work_turn_s: None,
        }
    );
    assert!(t_burst_work.pending_unacked.is_empty());
    assert_eq!(
        t_burst_work.on_bot_reply(Some("BW1"), false, 783.0),
        LagObservation {
            reply_lag_s: None,
            work_turn_s: Some(180.0),
        }
    );
    assert!(t_burst_work.active_work_turns.is_empty());

    // work_turn window ignores negative/NaN/Inf and caps at 20 samples.
    let mut ht = HealthTelemetry::new(1000.0);
    ht.record_work_turn(-5.0);
    ht.record_work_turn(f64::NAN);
    ht.record_work_turn(f64::INFINITY);
    assert!(ht.work_turn_samples.is_empty());
    for i in 1..=25 {
        ht.record_work_turn(i as f64);
    }
    assert_eq!(ht.work_turn_samples.len(), 20);
    assert_eq!(ht.work_turn_samples.first(), Some(&6.0));
    assert_eq!(ht.last_work_turn_s, Some(25.0));
}

#[test]
fn reply_lag_tracker_explicit_reaction_acks_but_status_and_auto_reactions_ignored() {
    let mut tracker = ReplyLagTracker::default();
    tracker.on_user_msg("R1", 100.0);

    // Daemon transient status and media receipts must NEVER count as interactive Chief reply.
    for ignored in ["💭", "⚙️", "⚠️", "🖼️", "🎧", "📎"] {
        assert_eq!(
            tracker.on_bot_explicit_reaction("R1", ignored, 100.2),
            None,
            "status/media emoji {ignored} must not spoof reply_lag"
        );
    }
    assert_eq!(tracker.pending_unacked.len(), 1);

    // Daemon auto-intake quiet-ack reaction is suppressed once via AUTO_INTAKE_REACTIONS ring.
    record_auto_intake_reaction("R1", "👌");
    assert!(take_auto_intake_reaction("R1", "👌"));
    assert!(!take_auto_intake_reaction("R1", "👌"));

    // Explicit Chief reaction consumes R1 with 4.0s lag so a later follow-up does not record 180s.
    assert_eq!(tracker.on_bot_explicit_reaction("R1", "🫡", 104.0), Some(4.0));
    assert!(tracker.pending_unacked.is_empty());
    assert_eq!(tracker.on_bot_reply(Some("R1"), false, 280.0), LagObservation::default());
}

#[test]
fn health_backward_compatible_with_legacy_health_json() {
    let td = TempDir::new("legacy-health");
    let cfg = make_cfg(td.path());
    let now = 2_000_000.0;
    let pid = std::process::id();
    let legacy = format!(
        "{{\"pid\":{pid},\"started_ts\":{},\"updated_ts\":{},\"state\":\"READY\",\"seq\":10,\"session_active\":true,\"heartbeat_ms\":100,\"last_reply_lag_s\":2.5,\"reply_lag_samples\":[2.0,2.5,3.0],\"reply_lag_count\":3,\"reply_lag_p50_s\":2.5,\"reply_lag_p95_s\":3.0,\"last_ack_ts\":{},\"missed_acks\":0,\"reconnects\":0,\"messages_in\":3,\"last_error\":\"\",\"listener_alive\":true,\"listener_missing_s\":0.0,\"deaf\":false}}\n",
        now - 100.0,
        now - 2.0,
        now - 5.0
    );
    fs::write(&cfg.health_file, legacy).unwrap();

    let report = evaluate_health_with_listener(&cfg, now, Some("active"), true, Some(true));
    assert!(report.ok);
    assert!(report.reasons.is_empty(), "reasons={:?}", report.reasons);
    assert_eq!(report.reply_lag_count, 3);
    assert_eq!(report.reply_lag_p50_s, Some(2.5));
    assert_eq!(report.work_turn_count, 0);
    assert_eq!(report.last_work_turn_s, None);
    assert_eq!(report.work_turn_p50_s, None);
    assert_eq!(report.work_turn_p95_s, None);
}

fn read_http_handshake(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&buf).into_owned();
        }
    }
}

fn read_client_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> WsFrame {
    let mut tmp = [0u8; 2048];
    loop {
        match decode_frame(buf, Some(true)) {
            Ok((frame, used)) => {
                buf.drain(..used);
                return frame;
            }
            Err(_) => {
                let n = stream.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

fn send_ws_text(stream: &mut TcpStream, text: &str) {
    let wire = encode_server_frame(&WsFrame::text(text)).unwrap();
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();
}

#[test]
fn daemon_loop_end_to_end_ack_then_completion_report_splits_lag_and_settles() {
    let td = TempDir::new("daemon-e2e-split");
    let cfg = make_cfg(td.path());
    let tok = fake_token();
    let http = MockHttp::default();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let cfg_srv = cfg.clone();

    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = read_http_handshake(&mut stream);
        let ws_key = req
            .lines()
            .find_map(|ln| {
                let (k, v) = ln.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let accept = compute_ws_accept(&ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();

        // 1. HELLO
        send_ws_text(&mut stream, r#"{"op":10,"d":{"heartbeat_interval":60000}}"#);
        let mut rbuf = Vec::new();
        let ident = read_client_frame(&mut stream, &mut rbuf);
        assert_eq!(ident.opcode, WsOpcode::Text);

        // 2. READY
        send_ws_text(
            &mut stream,
            r#"{"op":0,"s":1,"t":"READY","d":{"session_id":"sess-evo2","resume_gateway_url":"ws://127.0.0.1","user":{"id":"999000","username":"Chief"}}}"#,
        );

        // Wait for READY telemetry.
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&cfg_srv.health_file)
                && raw.contains("\"state\":\"READY\"")
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        // 3. Owner sends M1 -> daemon records pending_unacked + RECEIVED.
        send_ws_text(
            &mut stream,
            r#"{"op":0,"s":2,"t":"MESSAGE_CREATE","d":{"id":"70001","channel_id":"555666777","author":{"id":"111222333","username":"owner","bot":false},"content":"fix bug"}}"#,
        );

        let deadline_u = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline_u {
            if let Ok(raw) = fs::read_to_string(&cfg_srv.health_file)
                && raw.contains("\"messages_in\":1")
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            read_snapshot_or_default(&cfg_srv.state_snapshot_file).state,
            ChatState::Received
        );

        // Simulate pure-watch consuming inbox and Chief entering WORKING.
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        apply_status_at(&cfg_srv, "working", "fixing bug", now_s).unwrap();

        // 4. Chief sends --no-settle immediate ack referencing 70001.
        mark_no_settle_window(&cfg_srv.data_dir, 30.0, now_s);
        send_ws_text(
            &mut stream,
            r#"{"op":0,"s":3,"t":"MESSAGE_CREATE","d":{"id":"70002","channel_id":"555666777","author":{"id":"999000","username":"Chief","bot":true},"content":"ack working","message_reference":{"message_id":"70001"}}}"#,
        );

        let deadline_ack = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline_ack {
            if let Ok(raw) = fs::read_to_string(&cfg_srv.health_file)
                && raw.contains("\"reply_lag_count\":1")
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        // Must NOT have settled FSM during --no-settle ack.
        assert_eq!(
            read_snapshot_or_default(&cfg_srv.state_snapshot_file).state,
            ChatState::Working
        );

        // 5. Clear no-settle guard and send final settling completion report referencing 70001.
        thread::sleep(Duration::from_millis(120));
        clear_no_settle_window(&cfg_srv.data_dir);
        send_ws_text(
            &mut stream,
            r#"{"op":0,"s":4,"t":"MESSAGE_CREATE","d":{"id":"70003","channel_id":"555666777","author":{"id":"999000","username":"Chief","bot":true},"content":"completed","message_reference":{"message_id":"70001"}}}"#,
        );

        let deadline_done = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline_done {
            if let Ok(raw) = fs::read_to_string(&cfg_srv.health_file)
                && raw.contains("\"work_turn_count\":1")
                && read_snapshot_or_default(&cfg_srv.state_snapshot_file).state == ChatState::Idle
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        stop_srv.store(true, Ordering::SeqCst);
        let close = encode_server_frame(&WsFrame::close(Some(1000), "done").unwrap()).unwrap();
        let _ = stream.write_all(&close);
    });

    let opts = DaemonOptions {
        initial_backoff_s: 0.05,
        max_backoff_s: 0.2,
        tick_interval_s: 60.0,
        io_timeout_secs: 5,
        poll_slice_ms: 25,
        gateway_url_override: Some(format!("ws://127.0.0.1:{}/?v=10&encoding=json", addr.port())),
    };
    let rc = run_daemon_loop(&cfg, &tok, &http, &opts, &stop).unwrap();
    srv.join().unwrap();
    assert_eq!(rc, 0);

    let health_raw = fs::read_to_string(&cfg.health_file).unwrap();
    let val = json::parse(&health_raw).unwrap();
    let obj = val.as_object().unwrap();
    assert_eq!(
        obj.get("reply_lag_count").and_then(JsonValue::as_u64_exact),
        Some(1),
        "completion report must NOT add a second reply_lag sample: {health_raw}"
    );
    assert_eq!(
        obj.get("work_turn_count").and_then(JsonValue::as_u64_exact),
        Some(1),
        "completion report must record 1 work_turn sample: {health_raw}"
    );
    let rlag = obj
        .get("last_reply_lag_s")
        .and_then(JsonValue::as_f64)
        .unwrap();
    let wturn = obj
        .get("last_work_turn_s")
        .and_then(JsonValue::as_f64)
        .unwrap();
    assert!(rlag < 5.0, "expected fast ack lag, got {rlag}");
    assert!(wturn >= rlag, "work turn ({wturn}) must be >= first ack lag ({rlag})");
    assert_eq!(
        read_snapshot_or_default(&cfg.state_snapshot_file).state,
        ChatState::Idle
    );
}

#[test]
fn instant_auto_react_typing_stop_boundary_prevents_ghost_and_keeps_newer_msg() {
    let td = TempDir::new("auto-react-boundary");
    let cfg = make_cfg(td.path());
    let tok = fake_token();
    let http = MockHttp::default();
    let pfile = cfg.data_dir.join("pending-seen.json");

    // Pre-HTTP send_started_ts recorded in typing-stop.ts.
    let send_started_ts = 1000.000;
    write_typing_stop_signal(&cfg.data_dir, send_started_ts);

    // (a) Positive: already-replied message (arrival_ts < typing-stop.ts) is skipped
    // with ZERO HTTP call and ZERO ghost entry in pending-seen.json!
    let sent_old = execute_instant_auto_react_at(&cfg, &tok, &http, "3001", "💭", 999.900);
    assert!(!sent_old, "already-replied message must skip late 💭");
    assert!(http.calls().is_empty(), "skipped 💭 must not emit REST PUT");
    assert!(
        !pfile.exists(),
        "skipped 💭 must not leave a ghost pending-seen.json entry"
    );
    assert!(
        !has_recent_pending_thinking(&pfile, 1000.001, DEFAULT_THINKING_BURST_DEDUP_SECS),
        "skipped 💭 must not poison 10s burst-dedup"
    );

    // (b) Negative: brand-new message arriving 1ms AFTER send_started_ts is NOT skipped!
    let sent_new = execute_instant_auto_react_at(&cfg, &tok, &http, "3002", "💭", 1000.001);
    assert!(sent_new, "brand-new message 1ms after send_started_ts must NOT be skipped");
    assert_eq!(http.calls().len(), 1);
    assert!(http.calls()[0].1.contains("/messages/3002/reactions/%F0%9F%92%AD/@me"));
    assert!(pfile.exists());
    let raw_p = fs::read_to_string(&pfile).unwrap();
    assert!(raw_p.contains("\"3002\""), "pending-seen missing 3002: {raw_p}");
    assert!(!raw_p.contains("\"3001\""), "ghost 3001 leaked into pending-seen: {raw_p}");

    // (c) Boundary: exact same millisecond (arrival_ts == typing-stop.ts) uses strict `>` so not falsely skipped.
    let td_eq = TempDir::new("auto-react-eq");
    let cfg_eq = make_cfg(td_eq.path());
    let http_eq = MockHttp::default();
    write_typing_stop_signal(&cfg_eq.data_dir, send_started_ts);
    assert!(
        execute_instant_auto_react_at(&cfg_eq, &tok, &http_eq, "3003", "💭", send_started_ts),
        "strict > must not false-skip equal millisecond timestamp"
    );
    assert_eq!(http_eq.calls().len(), 1);

    // (d) Echo guard: newer unread RECEIVED message returns Preserved(Received) so daemon
    // skips typing-stop.ts and pending-seen clearing for the newer message.
    assert!(mark_message_received_at(&cfg, "3002", 1000.001).unwrap());
    assert_eq!(
        settle_state_for_bot_echo_at(&cfg, Some("3001"), 0, 1000.050).unwrap(),
        SettleOutcome::Preserved(ChatState::Received)
    );
    assert_eq!(
        settle_state_for_bot_echo_at(&cfg, Some("3002"), 1, 1000.050).unwrap(),
        SettleOutcome::Preserved(ChatState::Received)
    );

    // (e) P2 guard: AlreadyIdle reconcile must NOT overwrite a newer concurrent presence.json (actual.ts > snap.ts).
    let td_p2 = TempDir::new("presence-newer-guard");
    let cfg_p2 = make_cfg(td_p2.path());
    let idle_snap = ChatSnapshot {
        state: ChatState::Idle,
        seq: 10,
        ts: 2000.0,
        ..ChatSnapshot::default()
    };
    save_snapshot_atomic(&cfg_p2.state_snapshot_file, &idle_snap).unwrap();
    let newer_pres = PresenceState {
        state: "working".to_string(),
        discord_status: "online".to_string(),
        text: "施工中｜背景任務".to_string(),
        ts: 2005.0,
    };
    fs::write(&cfg_p2.presence_file, format!("{}\n", newer_pres.to_json())).unwrap();
    assert_eq!(
        settle_state_for_send_at(&cfg_p2, 2001.0).unwrap(),
        SettleOutcome::AlreadyIdle
    );
    let pres_after = read_presence_or_default(&cfg_p2.presence_file);
    assert_eq!(
        pres_after.state, "working",
        "must not revert newer concurrent presence.json (actual.ts > snap.ts)"
    );
}

#[test]
fn vs16_stripped_status_media_and_auto_intake_emojis_never_spoof_ack() {
    let mut tracker = ReplyLagTracker::default();
    tracker.on_user_msg("V1", 100.0);

    // Discord Gateway frequently strips U+FE0F (VS16) in MESSAGE_REACTION_ADD emoji.name.
    for stripped in ["⚙", "⚠", "🖼", "⚙️", "⚠️", "🖼️", "💭", "🎧", "📎"] {
        assert_eq!(
            tracker.on_bot_explicit_reaction("V1", stripped, 100.3),
            None,
            "VS16-stripped or full status/media emoji {stripped:?} must NEVER spoof ack"
        );
    }
    assert_eq!(tracker.pending_unacked.len(), 1);

    // Auto-intake quiet-ack pool emoji with VS16 ("✌️") must match stripped echo ("✌") and vice versa.
    record_auto_intake_reaction("V1", "✌️");
    assert!(
        take_auto_intake_reaction("V1", "✌"),
        "stripped Gateway echo '✌' must match recorded '✌️'"
    );
    assert!(!take_auto_intake_reaction("V1", "✌"));

    record_auto_intake_reaction("V2", "✌");
    assert!(
        take_auto_intake_reaction("V2", "✌️"),
        "VS16 '✌️' must match recorded stripped '✌'"
    );
    assert!(!take_auto_intake_reaction("V2", "✌️"));

    // Genuine explicit Chief reaction STILL records accurate interactive lag.
    assert_eq!(tracker.on_bot_explicit_reaction("V1", "🫡", 104.5), Some(4.5));
    assert!(tracker.pending_unacked.is_empty());
}
