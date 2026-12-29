use pure_patrol::json::JsonValue;
use pure_patrol::{
    PatrolOptions, format_taipei_iso, is_likely_actionable_owner_msg, now_ts, parse_iso_epoch,
    run_patrol_check,
};
use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn parse_iso_epoch_rejects_multibyte_utf8_without_panicking() {
    let cases = [
        "aéa-éa-éaTéa:éa:éaZ",
        "éé-éé-ééTéé:éé:ééZ",
        "2026-12-30T01:02:03+éa:éa",
        "2026-12-30T01:02:03+08:aé",
        "2026-12-30T01:02:03-08:aé",
        "2026-12-30T01:02:03-éééé",
        "2026-12-30T01:02:03+aéa",
        "2026-12-30T01:02:03.éZ",
        "2026-12-30T01:02:03é",
        "2026-12-30T01:02:03+08:00é",
        "中a-12-31T00:00:00Z",
        "2026-12-30T01:02:03+中文",
        "[éééééééééé] error",
    ];
    for input in cases {
        assert_eq!(
            parse_iso_epoch(input),
            None,
            "expected None without panic for {input:?}"
        );
    }
}

#[test]
fn parse_iso_epoch_rejects_invalid_fields_and_trailing_garbage() {
    let cases = [
        "",
        "+25:00",
        "-123",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-01-32T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
        "2026-01-01T-1:00:00Z",
        "2026-01-01T00:-1:00Z",
        "2026-01-01T00:00:-1Z",
        "+999-01-01T00:00:00Z",
        "-001-01-01T00:00:00Z",
        "2026-12-30T01:02:03+25:00",
        "2026-12-30T01:02:03+08:60",
        "2026-12-30T01:02:03+2500",
        "2026-12-30T01:02:03+0860",
        "2026-12-30T01:02:03+08:00junk",
        "2026-12-30T01:02:03+0800junk",
        "2026-12-30T01:02:03-123",
        "2026-12-30T01:02:03+01",
        "2026-12-30T01:02:03++1:00",
        "2026-12-30T01:02:03+-1:00",
    ];
    for input in cases {
        assert_eq!(
            parse_iso_epoch(input),
            None,
            "expected None for invalid timestamp {input:?}"
        );
    }
}

#[test]
fn parse_iso_epoch_accepts_valid_formats() {
    let base = parse_iso_epoch("2026-12-30T01:02:03Z").expect("valid Z timestamp");
    assert_eq!(parse_iso_epoch("2026-12-30T01:02:03z"), Some(base));
    assert_eq!(parse_iso_epoch("  2026-12-30T01:02:03Z  "), Some(base));
    assert_eq!(parse_iso_epoch("2026-12-30 01:02:03Z"), Some(base));
    assert_eq!(parse_iso_epoch("2026-12-30T01:02:03"), Some(base));
    assert_eq!(parse_iso_epoch("2026-12-30T09:02:03+08:00"), Some(base));
    assert_eq!(parse_iso_epoch("2026-12-30T09:02:03+0800"), Some(base));
    assert_eq!(parse_iso_epoch("2026-12-29T19:32:03-0530"), Some(base));
    assert_eq!(parse_iso_epoch("2026-12-30T01:02:03.25Z"), Some(base + 0.25));

    let expected_1234 = base - (12.0 * 3600.0 + 34.0 * 60.0);
    assert_eq!(
        parse_iso_epoch("2026-12-30T01:02:03+1234"),
        Some(expected_1234)
    );
    assert!(parse_iso_epoch("2024-02-29T00:00:00Z").is_some());
}

#[test]
fn patrol_error_log_and_actionable_msg_handle_utf8_safely() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = env::temp_dir().join(format!(
        "pure-patrol-utf8-ts-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let error_log = dir.join("errors.log");
    let (now_iso, _) = format_taipei_iso(now_ts());
    let ts_bracket = now_iso[..19].replace('T', " ");
    fs::write(
        &error_log,
        format!(
            "[éééééééééé] error\n\
             [123456789012345678é] error\n\
             [aéa-éa-éa éa:éa:éa] error\n\
             [2026-01-00 00:00:00] zero day\n\
             [{ts_bracket}] valid recent error\n"
        ),
    )
    .unwrap();

    let repos_cfg = dir.join("patrol.json");
    fs::write(&repos_cfg, "{\"repos\":[]}\n").unwrap();

    let (_rc, res) = run_patrol_check(&PatrolOptions {
        events_file: dir.join("events.jsonl"),
        events_cursor: dir.join("events.cursor"),
        state_file: dir.join("patrol-state.json"),
        error_log,
        repos_file: Some(repos_cfg),
        inbox_file: Some(dir.join("missing-inbox.jsonl")),
        tasks_file: Some(dir.join("missing-tasks.jsonl")),
        cooldown_s: None,
        no_write: true,
    });
    let err_issue = res
        .as_object()
        .and_then(|o| o.get("issues"))
        .and_then(JsonValue::as_array)
        .and_then(|arr| {
            arr.iter().find(|it| {
                it.as_object()
                    .and_then(|o| o.get("kind"))
                    .and_then(JsonValue::as_str)
                    == Some("errors_log")
            })
        })
        .expect("expected errors_log issue");
    assert_eq!(
        err_issue
            .as_object()
            .and_then(|o| o.get("count"))
            .and_then(JsonValue::as_f64),
        Some(1.0)
    );

    assert!(is_likely_actionable_owner_msg("請幫我 fixé這個問題"));
    assert!(is_likely_actionable_owner_msg("x_fix fix"));
    assert!(is_likely_actionable_owner_msg("把這個修好"));

    let _ = fs::remove_dir_all(&dir);
}
