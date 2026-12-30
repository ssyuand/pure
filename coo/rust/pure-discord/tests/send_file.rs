use pure_common::json::{self, JsonValue};
use pure_discord::config::Config;
use pure_discord::discord::{
    Attachment, DiscordError, HttpMethod, HttpResponse, HttpTransport, MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS, SecretToken, build_multipart_body, build_send_payload_with_attachments,
    generate_multipart_boundary, infer_attachment_mime, load_attachment, load_attachments,
    sanitize_attachment_filename, send_message_with_attachments_opts,
};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SAMPLE_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
    b'R', 0x00, 0xFF, 0x0D, 0x0A, 0x00,
];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "pure-discord-send-file-{label}-{}-{seq}-{nanos}",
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

fn run_cli(dir: &Path, args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_pure-discord");
    Command::new(bin)
        .args(args)
        .env("HOME", dir)
        .env("CHIEF_DISCORD_DATA_DIR", dir.join("data"))
        .env("CHIEF_DISCORD_META", dir.join("meta.env"))
        .env("CHIEF_DISCORD_ENV", dir.join("missing.env"))
        .env("DISCORD_CHANNEL_ID", "1234567890")
        .env_remove("DISCORD_BOT_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run pure-discord binary")
}

fn run_with_timeout<T: Send + 'static>(
    label: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("{label} blocked instead of returning promptly"))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Default)]
struct RecordedCall {
    method: Option<HttpMethod>,
    url: String,
    json_body: Option<String>,
    multipart_boundary: Option<String>,
    multipart_body: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
struct MockMultipartTransport {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    next_id: Arc<AtomicU64>,
}

impl HttpTransport for MockMultipartTransport {
    fn request(
        &self,
        method: HttpMethod,
        url: &str,
        _token: &SecretToken,
        json_body: Option<&str>,
        _timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1000;
        self.calls.lock().unwrap().push(RecordedCall {
            method: Some(method),
            url: url.to_string(),
            json_body: json_body.map(str::to_string),
            multipart_boundary: None,
            multipart_body: None,
        });
        Ok(HttpResponse::simple(200, format!("{{\"id\":\"{id}\"}}")))
    }

    fn request_multipart(
        &self,
        method: HttpMethod,
        url: &str,
        _token: &SecretToken,
        boundary: &str,
        body: &[u8],
        _timeout_secs: u64,
    ) -> Result<HttpResponse, DiscordError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 2000;
        self.calls.lock().unwrap().push(RecordedCall {
            method: Some(method),
            url: url.to_string(),
            json_body: None,
            multipart_boundary: Some(boundary.to_string()),
            multipart_body: Some(body.to_vec()),
        });
        Ok(HttpResponse::simple(200, format!("{{\"id\":\"{id}\"}}")))
    }
}

fn fake_token() -> SecretToken {
    let part_a = "fake";
    let part_b = "token-for-send-file-test";
    SecretToken::new(format!("{part_a}_{part_b}")).unwrap()
}

#[test]
fn dry_run_with_file_and_caption_returns_file_preview() {
    let tmp = TempDir::new("dry-caption");
    let icon = tmp.path().join("icon.png");
    fs::write(&icon, SAMPLE_PNG).unwrap();

    let out = run_cli(
        tmp.path(),
        &["send", "--dry-run", "--file", icon.to_str().unwrap(), "caption"],
    );
    assert!(
        out.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let parsed = json::parse(&stdout).expect("valid JSON output");
    let obj = parsed.as_object().expect("JSON object");
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(obj.get("dry_run").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(obj.get("chunks").and_then(JsonValue::as_f64), Some(1.0));

    let files = obj
        .get("files")
        .and_then(JsonValue::as_array)
        .expect("files array");
    assert_eq!(files.len(), 1);
    let f0 = files[0].as_object().expect("file object");
    assert_eq!(
        f0.get("filename").and_then(JsonValue::as_str),
        Some("icon.png")
    );
    assert_eq!(
        f0.get("size").and_then(JsonValue::as_f64),
        Some(SAMPLE_PNG.len() as f64)
    );
    assert_eq!(
        f0.get("mime").and_then(JsonValue::as_str),
        Some("image/png")
    );

    let payloads = obj
        .get("payloads")
        .and_then(JsonValue::as_array)
        .expect("payloads array");
    assert_eq!(payloads.len(), 1);
    let p0 = payloads[0].as_object().expect("payload object");
    assert_eq!(
        p0.get("content").and_then(JsonValue::as_str),
        Some("caption")
    );
    let atts = p0
        .get("attachments")
        .and_then(JsonValue::as_array)
        .expect("attachments array");
    assert_eq!(atts.len(), 1);
    assert_eq!(
        atts[0].as_object().unwrap().get("filename").and_then(JsonValue::as_str),
        Some("icon.png")
    );
}

#[test]
fn dry_run_with_file_without_text_succeeds() {
    let tmp = TempDir::new("dry-no-text");
    let icon = tmp.path().join("icon.png");
    fs::write(&icon, SAMPLE_PNG).unwrap();

    let out = run_cli(
        tmp.path(),
        &["send", "--dry-run", "--file", icon.to_str().unwrap()],
    );
    assert!(
        out.status.success(),
        "expected exit 0 without text, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let parsed = json::parse(&stdout).expect("valid JSON output");
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj.get("ok").and_then(JsonValue::as_bool), Some(true));
    let files = obj.get("files").and_then(JsonValue::as_array).unwrap();
    assert_eq!(files.len(), 1);
    let payloads = obj.get("payloads").and_then(JsonValue::as_array).unwrap();
    assert_eq!(payloads.len(), 1);
    let p0 = payloads[0].as_object().unwrap();
    assert!(
        p0.get("content").is_none()
            || p0.get("content").and_then(JsonValue::as_str) == Some(""),
        "content should be omitted or empty for file-only message: {p0:?}"
    );
    let atts = p0.get("attachments").and_then(JsonValue::as_array).unwrap();
    assert_eq!(atts.len(), 1);
}

#[test]
fn mime_type_mapping_covers_all_required_extensions() {
    let cases = [
        ("a.png", "image/png"),
        ("A.PNG", "image/png"),
        ("b.jpg", "image/jpeg"),
        ("c.JPEG", "image/jpeg"),
        ("d.gif", "image/gif"),
        ("e.webp", "image/webp"),
        ("f.txt", "text/plain"),
        ("g.log", "text/plain"),
        ("h.json", "application/json"),
        ("i.md", "text/markdown"),
        ("j.pdf", "application/pdf"),
        ("k.ogg", "audio/ogg"),
        ("l.mp3", "audio/mpeg"),
        ("m.wav", "audio/wav"),
        ("n.bin", "application/octet-stream"),
        ("Makefile", "application/octet-stream"),
    ];
    for (name, expected) in cases {
        assert_eq!(
            infer_attachment_mime(name),
            expected,
            "unexpected mime for {name}"
        );
    }
}

#[test]
fn dry_run_repeatable_file_and_equals_syntax_preserve_order() {
    let tmp = TempDir::new("dry-multi");
    let f1 = tmp.path().join("first.png");
    let f2 = tmp.path().join("second.txt");
    fs::write(&f1, SAMPLE_PNG).unwrap();
    fs::write(&f2, b"hello").unwrap();

    let eq_arg = format!("--file={}", f2.display());
    let out = run_cli(
        tmp.path(),
        &[
            "send",
            "--dry-run",
            "--file",
            f1.to_str().unwrap(),
            &eq_arg,
            "multi",
        ],
    );
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = json::parse(&String::from_utf8(out.stdout).unwrap()).unwrap();
    let files = parsed
        .as_object()
        .unwrap()
        .get("files")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(
        files[0].as_object().unwrap().get("filename").and_then(JsonValue::as_str),
        Some("first.png")
    );
    assert_eq!(
        files[1].as_object().unwrap().get("filename").and_then(JsonValue::as_str),
        Some("second.txt")
    );
    assert_eq!(
        files[1].as_object().unwrap().get("mime").and_then(JsonValue::as_str),
        Some("text/plain")
    );
}

#[test]
fn multipart_body_builder_preserves_raw_bytes_and_headers() {
    let att = Attachment {
        filename: "icon.png".to_string(),
        mime_type: "image/png".to_string(),
        bytes: SAMPLE_PNG.to_vec(),
    };
    let payload_json =
        build_send_payload_with_attachments("caption", Some("987654321"), std::slice::from_ref(&att))
            .unwrap();
    let parsed = json::parse(&payload_json).expect("payload_json valid JSON");
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj.get("content").and_then(JsonValue::as_str), Some("caption"));
    assert_eq!(
        obj.get("message_reference")
            .and_then(JsonValue::as_object)
            .and_then(|m| m.get("message_id"))
            .and_then(JsonValue::as_str),
        Some("987654321")
    );
    let atts = obj.get("attachments").and_then(JsonValue::as_array).unwrap();
    assert_eq!(atts.len(), 1);
    assert_eq!(
        atts[0].as_object().unwrap().get("id").and_then(JsonValue::as_f64),
        Some(0.0)
    );
    assert_eq!(
        atts[0].as_object().unwrap().get("filename").and_then(JsonValue::as_str),
        Some("icon.png")
    );

    let boundary = generate_multipart_boundary().expect("boundary");
    assert!(!boundary.is_empty());
    assert!(boundary
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

    let body = build_multipart_body(&boundary, &payload_json, &[att]).expect("multipart body");
    let start_marker = format!("--{boundary}\r\n");
    let end_marker = format!("\r\n--{boundary}--\r\n");
    assert!(body.starts_with(start_marker.as_bytes()));
    assert!(body.ends_with(end_marker.as_bytes()));

    let json_hdr = b"Content-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n";
    assert!(find_subslice(&body, json_hdr).is_some());
    assert!(find_subslice(&body, payload_json.as_bytes()).is_some());

    let file_hdr = b"Content-Disposition: form-data; name=\"files[0]\"; filename=\"icon.png\"\r\nContent-Type: image/png\r\n\r\n";
    let hdr_pos = find_subslice(&body, file_hdr).expect("files[0] header present");
    let data_start = hdr_pos + file_hdr.len();
    assert_eq!(&body[data_start..data_start + SAMPLE_PNG.len()], SAMPLE_PNG);
    assert_eq!(
        &body[data_start + SAMPLE_PNG.len()..data_start + SAMPLE_PNG.len() + end_marker.len()],
        end_marker.as_bytes()
    );
}

#[test]
fn malicious_filename_sanitized_in_multipart_header() {
    let evil_name = "evil\";\r\nX-Injected:1\\bad.png";
    let safe = sanitize_attachment_filename(Path::new(evil_name));
    assert!(!safe.contains('\r'));
    assert!(!safe.contains('\n'));
    assert!(!safe.contains('"'));
    assert!(!safe.contains(';'));
    assert!(!safe.contains('\\'));
    assert!(!safe.chars().any(char::is_control));
    assert!(safe.ends_with(".png"), "expected .png suffix, got {safe:?}");

    assert_eq!(sanitize_attachment_filename(Path::new("")), "attachment.bin");
    assert_eq!(sanitize_attachment_filename(Path::new(".")), "attachment.bin");
    assert_eq!(sanitize_attachment_filename(Path::new("..")), "attachment.bin");
    assert_eq!(
        sanitize_attachment_filename(Path::new("\r\n\";\\")),
        "attachment.bin"
    );

    let att = Attachment {
        filename: safe.clone(),
        mime_type: infer_attachment_mime(&safe).to_string(),
        bytes: SAMPLE_PNG.to_vec(),
    };
    let payload_json =
        build_send_payload_with_attachments("", None, std::slice::from_ref(&att)).unwrap();
    let boundary = "PureDiscordTestBoundary1234";
    let body = build_multipart_body(boundary, &payload_json, &[att]).unwrap();
    let body_text = String::from_utf8_lossy(&body);
    assert!(!body_text.contains("\r\nX-Injected:1"));
    assert!(body_text.contains(&format!("filename=\"{safe}\"")));
}

#[test]
fn send_message_with_attachments_records_files_in_history() {
    let tmp = TempDir::new("history");
    let cfg = Config::with_channel_id(tmp.path(), "555666777".to_string());
    let tok = fake_token();
    let mock = MockMultipartTransport::default();
    let f1 = tmp.path().join("shot.png");
    fs::write(&f1, SAMPLE_PNG).unwrap();
    let atts = load_attachments(&[f1]).unwrap();

    let res = send_message_with_attachments_opts(
        &cfg,
        &tok,
        &mock,
        "look at this",
        Some("444333"),
        &atts,
        1_700_000_100.0,
        true,
    )
    .expect("send_message_with_attachments_opts");
    assert_eq!(res.chunks, 1);
    assert_eq!(res.files, vec!["shot.png".to_string()]);
    assert!(res.to_json().contains("\"files\":[\"shot.png\"]"));

    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, Some(HttpMethod::Post));
    assert!(calls[0].url.ends_with("/channels/555666777/messages"));
    assert!(calls[0].json_body.is_none());
    assert!(calls[0].multipart_boundary.is_some());
    let body = calls[0].multipart_body.as_ref().unwrap();
    assert!(find_subslice(body, SAMPLE_PNG).is_some());

    let hist_raw = fs::read_to_string(&cfg.history_file).expect("history.jsonl");
    let line = hist_raw.lines().last().expect("history line");
    let parsed = json::parse(line).expect("valid history json");
    let files = parsed
        .as_object()
        .unwrap()
        .get("files")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].as_str(), Some("shot.png"));
}

#[test]
fn missing_file_rejected_fail_closed() {
    let tmp = TempDir::new("missing");
    let missing = tmp.path().join("does-not-exist.png");
    assert!(load_attachment(&missing).is_err());

    let out = run_cli(
        tmp.path(),
        &["send", "--dry-run", "--file", missing.to_str().unwrap(), "hi"],
    );
    assert!(!out.status.success(), "missing file must fail");
}

#[test]
fn directory_rejected_fail_closed() {
    let tmp = TempDir::new("dir");
    let dir_path = tmp.path().join("subdir");
    fs::create_dir(&dir_path).unwrap();
    assert!(load_attachment(&dir_path).is_err());

    let out = run_cli(
        tmp.path(),
        &["send", "--dry-run", "--file", dir_path.to_str().unwrap(), "hi"],
    );
    assert!(!out.status.success(), "directory must fail");
}

#[cfg(unix)]
#[test]
fn symlink_rejected_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlink");
    let real = tmp.path().join("real.png");
    fs::write(&real, SAMPLE_PNG).unwrap();
    let link = tmp.path().join("link.png");
    symlink(&real, &link).unwrap();

    assert!(load_attachment(&link).is_err());

    let out = run_cli(
        tmp.path(),
        &["send", "--dry-run", "--file", link.to_str().unwrap(), "hi"],
    );
    assert!(!out.status.success(), "symlink must fail");
}

#[cfg(unix)]
#[test]
fn fifo_rejected_without_blocking() {
    let tmp = TempDir::new("fifo");
    let fifo = tmp.path().join("pipe.png");
    let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(status.success());

    let fifo_c = fifo.clone();
    let lib_res = run_with_timeout("load_attachment(fifo)", move || load_attachment(&fifo_c));
    assert!(lib_res.is_err(), "FIFO must be rejected");

    let dir_c = tmp.path().to_path_buf();
    let fifo_s = fifo.to_str().unwrap().to_string();
    let cli_out = run_with_timeout("cli --file fifo", move || {
        run_cli(&dir_c, &["send", "--dry-run", "--file", &fifo_s, "hi"])
    });
    assert!(!cli_out.status.success(), "CLI must reject FIFO");
}

#[test]
fn oversized_file_rejected_fail_closed() {
    let tmp = TempDir::new("oversized");
    let too_big = tmp.path().join("too-big.bin");
    let f = File::create(&too_big).unwrap();
    f.set_len(MAX_ATTACHMENT_BYTES + 1).unwrap();
    drop(f);

    assert!(load_attachment(&too_big).is_err());

    let out = run_cli(
        tmp.path(),
        &["send", "--dry-run", "--file", too_big.to_str().unwrap(), "hi"],
    );
    assert!(!out.status.success(), "file > 10 MiB must fail");

    let exact_limit = tmp.path().join("exact-limit.bin");
    let f2 = File::create(&exact_limit).unwrap();
    f2.set_len(MAX_ATTACHMENT_BYTES).unwrap();
    drop(f2);
    let loaded = load_attachment(&exact_limit).expect("exact 10 MiB file allowed");
    assert_eq!(loaded.bytes.len() as u64, MAX_ATTACHMENT_BYTES);
}

#[test]
fn more_than_ten_files_rejected_fail_closed() {
    let tmp = TempDir::new("max-files");
    let mut paths = Vec::new();
    for idx in 0..=MAX_ATTACHMENTS {
        let p = tmp.path().join(format!("f{idx}.txt"));
        fs::write(&p, b"ok").unwrap();
        paths.push(p);
    }

    assert!(load_attachments(&paths[..MAX_ATTACHMENTS]).is_ok());
    assert!(load_attachments(&paths).is_err());

    let mut args = vec!["send", "--dry-run"];
    for p in &paths[..MAX_ATTACHMENTS] {
        args.push("--file");
        args.push(p.to_str().unwrap());
    }
    let ok_out = run_cli(tmp.path(), &args);
    assert!(
        ok_out.status.success(),
        "10 files must succeed, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    args.push("--file");
    args.push(paths[MAX_ATTACHMENTS].to_str().unwrap());
    let err_out = run_cli(tmp.path(), &args);
    assert!(!err_out.status.success(), "11 files must fail");
}

#[test]
fn empty_message_without_file_still_rejected() {
    let tmp = TempDir::new("empty-no-file");
    let out = run_cli(tmp.path(), &["send", "--dry-run"]);
    assert!(!out.status.success());

    let out_stdin = run_cli(tmp.path(), &["send", "--dry-run", "--stdin"]);
    assert!(!out_stdin.status.success());
}

#[test]
fn multipart_builder_rejects_unsafe_or_colliding_boundary() {
    let att = Attachment {
        filename: "note.txt".to_string(),
        mime_type: "text/plain".to_string(),
        bytes: b"contains COLLIDE123 inside".to_vec(),
    };
    let payload = "{\"content\":\"ok\"}";
    assert!(build_multipart_body("", payload, &[]).is_err());
    assert!(build_multipart_body("bad\r\nboundary", payload, &[]).is_err());
    assert!(build_multipart_body("COLLIDE123", payload, &[att]).is_err());
}

#[test]
fn direct_attachment_traversal_filenames_sanitized_in_payload_and_multipart() {
    let cases = [
        ("../../etc/passwd", "passwd"),
        ("a\\b\\icon.png", "icon.png"),
        ("../../", "attachment.bin"),
        ("sub/..", "attachment.bin"),
    ];
    for (raw_name, expected) in cases {
        let att = Attachment {
            filename: raw_name.to_string(),
            mime_type: "application/octet-stream".to_string(),
            bytes: b"data".to_vec(),
        };
        let payload_json =
            build_send_payload_with_attachments("hi", None, std::slice::from_ref(&att)).unwrap();
        let parsed = json::parse(&payload_json).expect("valid payload JSON");
        let got_name = parsed
            .as_object()
            .unwrap()
            .get("attachments")
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("filename")
            .and_then(JsonValue::as_str)
            .unwrap();
        assert_eq!(got_name, expected, "payload filename mismatch for {raw_name:?}");

        let body = build_multipart_body("PureDiscordTestBound99", &payload_json, &[att]).unwrap();
        let body_text = String::from_utf8_lossy(&body);
        assert!(
            body_text.contains(&format!("filename=\"{expected}\"")),
            "multipart header missing sanitized filename={expected:?} for {raw_name:?}: {body_text}"
        );
        assert!(
            !body_text.contains("filename=\"../../"),
            "traversal leaked into Content-Disposition: {body_text}"
        );
    }

    assert_eq!(
        sanitize_attachment_filename(Path::new("a\\b\\icon.png")),
        "icon.png"
    );
}

#[test]
fn multi_chunk_send_with_file_attaches_on_final_chunk_and_reply_on_first() {
    let tmp = TempDir::new("multi-chunk");
    let cfg = Config::with_channel_id(tmp.path(), "555666777".to_string());
    let tok = fake_token();
    let mock = MockMultipartTransport::default();
    let f1 = tmp.path().join("report.txt");
    fs::write(&f1, b"report bytes").unwrap();
    let atts = load_attachments(&[f1]).unwrap();
    let long_text = format!("{} {}", "alpha".repeat(300), "omega".repeat(300));

    let res = send_message_with_attachments_opts(
        &cfg,
        &tok,
        &mock,
        &long_text,
        Some("111222333"),
        &atts,
        1_700_000_200.0,
        true,
    )
    .expect("multi-chunk send with attachment");
    assert_eq!(res.chunks, 2);
    assert_eq!(res.files, vec!["report.txt".to_string()]);

    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);

    // Chunk 0: JSON only with message_reference, no multipart.
    let c0_json = calls[0].json_body.as_deref().expect("chunk 0 JSON body");
    assert!(calls[0].multipart_body.is_none());
    let c0_parsed = json::parse(c0_json).unwrap();
    assert_eq!(
        c0_parsed
            .as_object()
            .unwrap()
            .get("message_reference")
            .and_then(JsonValue::as_object)
            .and_then(|m| m.get("message_id"))
            .and_then(JsonValue::as_str),
        Some("111222333")
    );

    // Chunk 1: multipart with attachment and no message_reference.
    assert!(calls[1].json_body.is_none());
    let c1_body = calls[1].multipart_body.as_deref().expect("chunk 1 multipart body");
    assert!(find_subslice(c1_body, b"report bytes").is_some());
    assert!(find_subslice(c1_body, b"message_reference").is_none());
}

#[test]
fn empty_file_flag_values_rejected() {
    let tmp = TempDir::new("empty-flag");
    let out_space = run_cli(tmp.path(), &["send", "--dry-run", "--file", "", "hi"]);
    assert!(!out_space.status.success(), "--file \"\" must fail");

    let out_eq = run_cli(tmp.path(), &["send", "--dry-run", "--file=", "hi"]);
    assert!(!out_eq.status.success(), "--file= must fail");
}
