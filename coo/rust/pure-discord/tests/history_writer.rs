use pure_discord::config::Config;
use pure_discord::daemon::{
    InteractionAction, MessageAction, format_history_human, process_interaction_create,
    process_message_create, read_history_tail,
};
use pure_discord::discord::{
    DiscordError, HttpMethod, HttpResponse, HttpTransport, MAX_CHUNK_CHARS, SecretToken,
    send_message_chunks_opts,
};
use pure_discord::json::{self, JsonValue};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_cfg(label: &str, channel_id: &str, owner_id: &str) -> Config {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-hist-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::with_channel_id(dir, channel_id.to_string());
    cfg.owner_user_id = owner_id.to_string();
    cfg
}

fn fake_token() -> SecretToken {
    let tok = [
        "MTIzNDU2Nzg5MDEyMzQ1Njc4",
        "GhIjKl",
        "MnOpQrStUvWxYz0123456789",
    ]
    .join(".");
    SecretToken::new(tok).unwrap()
}

struct MockTransport {
    responses: Mutex<VecDeque<HttpResponse>>,
}

impl MockTransport {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
        }
    }
}

impl HttpTransport for MockTransport {
    fn request(
        &self,
        _method: HttpMethod,
        _url: &str,
        _token: &SecretToken,
        _json_body: Option<&str>,
        _timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| DiscordError::Transport("no mock response queued".to_string()))
    }
}

fn read_history_lines(path: &Path) -> Vec<JsonValue> {
    let raw = fs::read_to_string(path).unwrap_or_default();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| json::parse(l).expect("each history.jsonl line must be valid JSON"))
        .collect()
}

fn assert_legacy_required_keys(obj: &std::collections::BTreeMap<String, JsonValue>) {
    for key in [
        "id",
        "ts",
        "author",
        "author_id",
        "is_bot",
        "is_webhook",
        "channel_id",
        "content",
        "images",
        "audio",
        "files",
        "source",
    ] {
        assert!(
            obj.contains_key(key),
            "missing required legacy history key '{key}' in {obj:?}"
        );
    }
    assert!(!obj.contains_key("dir"), "unexpected legacy-incompatible key 'dir'");
    assert!(
        !obj.contains_key("attachments"),
        "unexpected legacy-incompatible key 'attachments'"
    );
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{} must be mode 0600, got {mode:o}", path.display());
}

fn assert_iso8601_str(ts: &str) {
    assert!(
        ts.len() >= 19 && ts.as_bytes()[4] == b'-' && ts.as_bytes()[7] == b'-' && ts.as_bytes()[10] == b'T',
        "expected ISO-8601 timestamp string, got {ts:?}"
    );
}

#[test]
fn inbound_message_create_appends_exact_legacy_schema_0600() {
    let cfg = temp_cfg("inbound", "555666777", "111222333");
    let fake_secret = ["sk", "-proj-0123456789abcdef0123456789"].concat();
    let payload_str = format!(
        r#"{{"id":"1001","channel_id":"555666777","timestamp":"2026-12-30T04:00:00Z","author":{{"id":"111222333","global_name":"syuan","username":"syuan_u","bot":false}},"content":"哈囉 🚀\nline2\t\u0007token={fake_secret}","attachments":[{{"filename":"shot.png","content_type":"image/png"}},{{"filename":"voice.ogg","content_type":"audio/ogg"}},{{"filename":"notes.txt","content_type":"text/plain"}}]}}"#
    );
    let payload = json::parse(&payload_str).unwrap();

    match process_message_create(&cfg, &payload, "999888").unwrap() {
        MessageAction::Enqueued(rec) => assert_eq!(rec.id, "1001"),
        other => panic!("expected Enqueued, got {other:?}"),
    }

    assert!(cfg.history_file.exists(), "history.jsonl must be created on inbound message");
    #[cfg(unix)]
    assert_mode_0600(&cfg.history_file);
    #[cfg(unix)]
    {
        let lock_path = PathBuf::from(format!("{}.lock", cfg.history_file.display()));
        assert_mode_0600(&lock_path);
    }

    let lines = read_history_lines(&cfg.history_file);
    assert_eq!(lines.len(), 1);
    let obj = lines[0].as_object().unwrap();
    assert_legacy_required_keys(obj);
    assert_eq!(obj.get("id").and_then(JsonValue::as_str), Some("1001"));
    assert_eq!(obj.get("ts").and_then(JsonValue::as_str), Some("2026-12-30T04:00:00Z"));
    assert_eq!(obj.get("author").and_then(JsonValue::as_str), Some("syuan"));
    assert_eq!(obj.get("author_id").and_then(JsonValue::as_str), Some("111222333"));
    assert_eq!(obj.get("is_bot").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("is_webhook").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("channel_id").and_then(JsonValue::as_str), Some("555666777"));
    assert_eq!(obj.get("source").and_then(JsonValue::as_str), Some("gateway"));

    let content = obj.get("content").and_then(JsonValue::as_str).unwrap();
    assert!(content.contains("哈囉 🚀\nline2\t\u{0007}"));
    assert!(!content.contains(&fake_secret), "secret must be redacted in history.jsonl");

    assert_eq!(obj.get("images").and_then(JsonValue::as_array).unwrap().len(), 1);
    assert_eq!(obj.get("audio").and_then(JsonValue::as_array).unwrap().len(), 1);
    assert_eq!(obj.get("files").and_then(JsonValue::as_array).unwrap().len(), 1);

    // Reader parity.
    let tail = read_history_tail(&cfg.history_file, 5);
    assert_eq!(tail.len(), 1);
    let human = format_history_human(&tail);
    assert!(human.contains("[2026-12-30 04:00:00] (human) syuan: 哈囉 🚀"));

    // Missing timestamp falls back to ISO-8601 (never bare epoch float).
    let no_ts = json::parse(
        r#"{"id":"1002","channel_id":"555666777","author":{"id":"111222333","username":"syuan","bot":false},"content":"no ts"}"#,
    )
    .unwrap();
    process_message_create(&cfg, &no_ts, "999888").unwrap();
    let lines2 = read_history_lines(&cfg.history_file);
    assert_eq!(lines2.len(), 2);
    assert_iso8601_str(
        lines2[1]
            .as_object()
            .unwrap()
            .get("ts")
            .and_then(JsonValue::as_str)
            .unwrap(),
    );

    let _ = fs::remove_dir_all(&cfg.data_dir);
}

#[test]
fn message_create_records_bot_webhook_quick_cmd_and_filters_unallowed() {
    let cfg = temp_cfg("variants", "555666777", "111222333");

    // Negative: wrong channel and unauthorized non-bot user must NOT be recorded.
    let wrong_ch = json::parse(
        r#"{"id":"2001","channel_id":"999","author":{"id":"111222333","username":"syuan","bot":false},"content":"wrong"}"#,
    )
    .unwrap();
    let unallowed = json::parse(
        r#"{"id":"2002","channel_id":"555666777","author":{"id":"444555","username":"stranger","bot":false},"content":"nope"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &wrong_ch, "999888").unwrap(),
        MessageAction::IgnoredChannel
    );
    assert_eq!(
        process_message_create(&cfg, &unallowed, "999888").unwrap(),
        MessageAction::IgnoredUnallowedUser
    );
    assert!(!cfg.history_file.exists());

    // Positive: embed-only bot message recorded in history, NOT in inbox.
    let bot_embed = json::parse(
        r#"{"id":"2003","channel_id":"555666777","timestamp":"2026-12-30T04:01:00Z","author":{"id":"999888","username":"Chief","bot":true},"content":"","embeds":[{"title":"Status","description":"All green","fields":[{"name":"Mode","value":"live"}],"footer":{"text":"v1"}}]}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &bot_embed, "999888").unwrap(),
        MessageAction::IgnoredBot
    );

    // Positive: webhook message recorded with is_webhook=true, NOT in inbox.
    let wh = json::parse(
        r#"{"id":"2004","channel_id":"555666777","timestamp":"2026-12-30T04:02:00Z","webhook_id":"777111","author":{"id":"777111","username":"Alerts"},"content":"deploy done"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &wh, "999888").unwrap(),
        MessageAction::IgnoredWebhook
    );

    // Positive: authorized owner quick command recorded in history, NOT in inbox.
    let qc = json::parse(
        r#"{"id":"2005","channel_id":"555666777","timestamp":"2026-12-30T04:03:00Z","author":{"id":"111222333","username":"syuan","bot":false},"content":"!ping"}"#,
    )
    .unwrap();
    assert!(matches!(
        process_message_create(&cfg, &qc, "999888").unwrap(),
        MessageAction::QuickCmd(_, _)
    ));

    // Negative: duplicate message id replay must NOT append a duplicate row.
    assert_eq!(
        process_message_create(&cfg, &wh, "999888").unwrap(),
        MessageAction::IgnoredWebhook
    );

    assert!(!cfg.inbox_file.exists(), "bot/webhook/quick_cmd must not enqueue to inbox.jsonl");
    let lines = read_history_lines(&cfg.history_file);
    assert_eq!(lines.len(), 3, "expected 3 deduplicated history rows, got {lines:?}");

    let o0 = lines[0].as_object().unwrap();
    assert_legacy_required_keys(o0);
    assert_eq!(o0.get("id").and_then(JsonValue::as_str), Some("2003"));
    assert_eq!(o0.get("is_bot").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(o0.get("is_webhook").and_then(JsonValue::as_bool), Some(false));
    let emb = o0.get("embeds_text").and_then(JsonValue::as_str).unwrap_or("");
    assert!(emb.contains("Status") && emb.contains("All green") && emb.contains("Mode: live"));

    let o1 = lines[1].as_object().unwrap();
    assert_legacy_required_keys(o1);
    assert_eq!(o1.get("id").and_then(JsonValue::as_str), Some("2004"));
    assert_eq!(o1.get("is_webhook").and_then(JsonValue::as_bool), Some(true));

    let o2 = lines[2].as_object().unwrap();
    assert_legacy_required_keys(o2);
    assert_eq!(o2.get("id").and_then(JsonValue::as_str), Some("2005"));
    assert_eq!(o2.get("content").and_then(JsonValue::as_str), Some("!ping"));
    assert_eq!(o2.get("source").and_then(JsonValue::as_str), Some("gateway"));

    let _ = fs::remove_dir_all(&cfg.data_dir);
}

#[test]
fn outbound_send_message_chunks_opts_appends_legacy_schema_and_dedups_echo() {
    let cfg = temp_cfg("outbound", "555666777", "111222333");
    let tok = fake_token();
    let fake_secret = ["sk", "-proj-9876543210abcdef9876543210"].concat();
    let tr = MockTransport::new(vec![
        HttpResponse::simple(
            200,
            r#"{"id":"3001","channel_id":"555666777","timestamp":"2026-12-30T04:10:00.250000+00:00","author":{"id":"999888","username":"Chief","bot":true}}"#,
        ),
        // Fallback response without id/timestamp/author.
        HttpResponse::simple(200, "{}"),
        // Multi-chunk responses (2 chunks).
        HttpResponse::simple(
            200,
            r#"{"id":"3003","channel_id":"555666777","timestamp":"2026-12-30T04:11:00Z","author":{"id":"999888","username":"Chief","bot":true}}"#,
        ),
        HttpResponse::simple(
            200,
            r#"{"id":"3004","channel_id":"555666777","timestamp":"2026-12-30T04:11:01Z","author":{"id":"999888","username":"Chief","bot":true}}"#,
        ),
    ]);

    // 1. Standard reply send with secret redaction & no_settle=false (quick_cmd style).
    let msg = format!("收到！secret={fake_secret}");
    let res1 = send_message_chunks_opts(&cfg, &tok, &tr, &msg, Some("1001"), 1_798_603_800.25, false)
        .unwrap();
    assert_eq!(res1.message_ids, vec!["3001"]);
    #[cfg(unix)]
    assert_mode_0600(&cfg.history_file);

    // 2. Subsequent gateway echo of id "3001" must NOT create a duplicate history record.
    let echo = json::parse(
        r#"{"id":"3001","channel_id":"555666777","timestamp":"2026-12-30T04:10:00.250000+00:00","author":{"id":"999888","username":"Chief","bot":true},"content":"echo"}"#,
    )
    .unwrap();
    assert_eq!(
        process_message_create(&cfg, &echo, "999888").unwrap(),
        MessageAction::IgnoredBot
    );

    // 3. Fallback when REST omits id/timestamp/author.
    send_message_chunks_opts(&cfg, &tok, &tr, "fallback ping", None, 1_798_603_810.0, true)
        .unwrap();

    // 4. Multi-chunk send records each chunk in order.
    let long = format!("{}\n{}", "a".repeat(MAX_CHUNK_CHARS - 10), "b".repeat(120));
    let res_multi = send_message_chunks_opts(&cfg, &tok, &tr, &long, None, 1_798_603_860.0, true)
        .unwrap();
    assert_eq!(res_multi.chunks, 2);

    let lines = read_history_lines(&cfg.history_file);
    assert_eq!(lines.len(), 4, "expected 4 history rows (deduped echo + fallback + 2 chunks)");

    let r0 = lines[0].as_object().unwrap();
    assert_legacy_required_keys(r0);
    assert_eq!(r0.get("id").and_then(JsonValue::as_str), Some("3001"));
    assert_eq!(r0.get("author").and_then(JsonValue::as_str), Some("Chief"));
    assert_eq!(r0.get("author_id").and_then(JsonValue::as_str), Some("999888"));
    assert_eq!(r0.get("is_bot").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(r0.get("is_webhook").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(r0.get("source").and_then(JsonValue::as_str), Some("send"));
    let c0 = r0.get("content").and_then(JsonValue::as_str).unwrap();
    assert!(c0.contains("收到！") && !c0.contains(&fake_secret));

    let r1 = lines[1].as_object().unwrap();
    assert_legacy_required_keys(r1);
    assert!(
        r1.get("id")
            .and_then(JsonValue::as_str)
            .unwrap()
            .starts_with("local_")
    );
    assert_eq!(r1.get("author").and_then(JsonValue::as_str), Some("Chief"));
    assert_iso8601_str(r1.get("ts").and_then(JsonValue::as_str).unwrap());
    assert_eq!(r1.get("source").and_then(JsonValue::as_str), Some("send"));

    assert_eq!(lines[2].as_object().unwrap().get("id").and_then(JsonValue::as_str), Some("3003"));
    assert_eq!(lines[3].as_object().unwrap().get("id").and_then(JsonValue::as_str), Some("3004"));

    let _ = fs::remove_dir_all(&cfg.data_dir);
}

#[test]
fn interaction_create_appends_interaction_history_record() {
    let cfg = temp_cfg("interaction", "555666777", "111222333");
    let tok = fake_token();
    let tr = MockTransport::new(vec![HttpResponse::simple(204, "")]);

    let unauth = json::parse(
        r#"{"id":"4001","type":3,"token":"tok_unauth","channel_id":"555666777","member":{"user":{"id":"999","username":"bad","bot":false}},"data":{"custom_id":"btn_x","component_type":2}}"#,
    )
    .unwrap();
    assert_eq!(
        process_interaction_create(&cfg, &tok, &tr, &unauth, "999888").unwrap(),
        InteractionAction::IgnoredUnallowedUser
    );
    assert!(!cfg.history_file.exists());

    let btn = json::parse(
        r#"{"id":"4002","type":3,"token":"tok_ok","channel_id":"555666777","member":{"user":{"id":"111222333","global_name":"syuan","username":"syuan_u","bot":false}},"data":{"custom_id":"btn_approve","component_type":2}}"#,
    )
    .unwrap();
    assert!(matches!(
        process_interaction_create(&cfg, &tok, &tr, &btn, "999888").unwrap(),
        InteractionAction::Enqueued(_)
    ));

    let lines = read_history_lines(&cfg.history_file);
    assert_eq!(lines.len(), 1);
    let obj = lines[0].as_object().unwrap();
    assert_legacy_required_keys(obj);
    assert_eq!(obj.get("id").and_then(JsonValue::as_str), Some("ix-4002"));
    assert_eq!(obj.get("author").and_then(JsonValue::as_str), Some("syuan"));
    assert_eq!(obj.get("author_id").and_then(JsonValue::as_str), Some("111222333"));
    assert_eq!(obj.get("is_bot").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("is_webhook").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("source").and_then(JsonValue::as_str), Some("interaction"));
    assert_eq!(obj.get("content").and_then(JsonValue::as_str), Some("[Button: btn_approve]"));
    assert_iso8601_str(obj.get("ts").and_then(JsonValue::as_str).unwrap());
    #[cfg(unix)]
    assert_mode_0600(&cfg.history_file);

    let _ = fs::remove_dir_all(&cfg.data_dir);
}

#[cfg(unix)]
#[test]
fn history_write_refuses_symlink_without_touching_target_or_failing_delivery() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let cfg = temp_cfg("symlink", "555666777", "111222333");
    let tok = fake_token();
    let decoy = cfg.data_dir.join("decoy.txt");
    fs::write(&decoy, "untouched").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&decoy, &cfg.history_file).unwrap();

    // Inbound delivery succeeds despite symlinked history.jsonl.
    let inbound = json::parse(
        r#"{"id":"5001","channel_id":"555666777","timestamp":"2026-12-30T04:20:00Z","author":{"id":"111222333","username":"syuan","bot":false},"content":"hello"}"#,
    )
    .unwrap();
    assert!(matches!(
        process_message_create(&cfg, &inbound, "999888").unwrap(),
        MessageAction::Enqueued(_)
    ));

    // Outbound send succeeds despite symlinked history.jsonl.
    let tr = MockTransport::new(vec![HttpResponse::simple(
        200,
        r#"{"id":"5002","channel_id":"555666777","timestamp":"2026-12-30T04:20:01Z","author":{"id":"999888","username":"Chief","bot":true}}"#,
    )]);
    assert!(
        send_message_chunks_opts(&cfg, &tok, &tr, "reply", Some("5001"), 1_798_604_401.0, false)
            .is_ok()
    );

    // Decoy content and permissions must be completely untouched.
    assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");
    assert_eq!(fs::metadata(&decoy).unwrap().permissions().mode() & 0o777, 0o644);

    // Now test symlinked history.jsonl.lock.
    fs::remove_file(&cfg.history_file).unwrap();
    let lock_path = PathBuf::from(format!("{}.lock", cfg.history_file.display()));
    let _ = fs::remove_file(&lock_path);
    symlink(&decoy, &lock_path).unwrap();

    let inbound2 = json::parse(
        r#"{"id":"5003","channel_id":"555666777","timestamp":"2026-12-30T04:21:00Z","author":{"id":"111222333","username":"syuan","bot":false},"content":"hello2"}"#,
    )
    .unwrap();
    assert!(matches!(
        process_message_create(&cfg, &inbound2, "999888").unwrap(),
        MessageAction::Enqueued(_)
    ));
    assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");
    assert_eq!(fs::metadata(&decoy).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(!cfg.history_file.exists(), "history.jsonl must not be written when lock acquisition fails");

    let _ = fs::remove_dir_all(&cfg.data_dir);
}
