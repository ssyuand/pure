use pure_compact::json::JsonValue;
use pure_compact::{find_busy_children, parse_timestamp_value};
use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn parse_timestamp_value_rejects_multibyte_utf8_without_panicking() {
    let cases = [
        "aéa-éa-éaTéa:éa:éaZ",
        "éé-éé-ééTéé:éé:ééZ",
        "2026-12-30T01:02:03+éa:éa",
        "2026-12-30T01:02:03+aéa",
        "2026-12-30T01:02:03-aéa",
        "2026-12-30T01:02:03-éééé",
        "2026-12-30T01:02:03+08:aé",
        "2026-12-30T01:02:03-08:aé",
        "2026-12-30T01:02:03.éZ",
        "2026-12-30T01:02:03é",
        "2026-12-30T01:02:03+08:00é",
        "中a-12-31T00:00:00Z",
        "2026-12-30T01:02:03+中文",
    ];
    for input in cases {
        assert_eq!(
            parse_timestamp_value(&JsonValue::String(input.to_string())),
            None,
            "expected None without panic for {input:?}"
        );
    }
}

#[test]
fn parse_timestamp_value_rejects_invalid_fields_and_offsets() {
    let cases = [
        "",
        "NaN",
        "inf",
        "+25:00",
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
        "2026-12-30T01:02:03+1.50",
        "2026-12-30T01:02:03+1e20",
        "2026-12-30T01:02:03+08:00junk",
        "2026-12-30T01:02:03-123",
        "2026-12-30T01:02:03+12",
        "2026-12-30T01:02:03++1:00",
        "2026-12-30T01:02:03+-1:00",
    ];
    for input in cases {
        assert_eq!(
            parse_timestamp_value(&JsonValue::String(input.to_string())),
            None,
            "expected None for invalid timestamp {input:?}"
        );
    }
}

#[test]
fn parse_timestamp_value_accepts_valid_formats() {
    assert_eq!(
        parse_timestamp_value(&JsonValue::Number(1_798_000_000.0)),
        Some(1_798_000_000.0)
    );
    assert_eq!(
        parse_timestamp_value(&JsonValue::String("1798000000.5".to_string())),
        Some(1_798_000_000.5)
    );

    let base = parse_timestamp_value(&JsonValue::String("2026-12-30T01:02:03Z".to_string()))
        .expect("valid Z timestamp");
    for (raw, expected) in [
        ("2026-12-30T01:02:03z", base),
        ("  2026-12-30T01:02:03Z  ", base),
        ("2026-12-30 01:02:03Z", base),
        ("2026-12-30T01:02:03", base),
        ("2026-12-30T09:02:03+08:00", base),
        ("2026-12-30T09:02:03+0800", base),
        ("2026-12-29T19:32:03-0530", base),
        ("2026-12-30T01:02:03.25Z", base + 0.25),
        (
            "2026-12-30T01:02:03+1234",
            base - (12.0 * 3600.0 + 34.0 * 60.0),
        ),
    ] {
        assert_eq!(
            parse_timestamp_value(&JsonValue::String(raw.to_string())),
            Some(expected),
            "unexpected result for {raw:?}"
        );
    }
    assert!(
        parse_timestamp_value(&JsonValue::String("2024-02-29T00:00:00Z".to_string())).is_some()
    );
}

#[test]
fn find_busy_children_handles_truncated_and_utf8_stat_without_panicking() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let proc_root = env::temp_dir().join(format!(
        "pure-compact-utf8-stat-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&proc_root);
    fs::create_dir_all(proc_root.join("100")).unwrap();
    fs::create_dir_all(proc_root.join("101")).unwrap();
    fs::create_dir_all(proc_root.join("102")).unwrap();

    fs::write(proc_root.join("100/stat"), ")").unwrap();
    fs::write(proc_root.join("100/cmdline"), b"agy\0").unwrap();
    fs::write(proc_root.join("101/stat"), ")é").unwrap();
    fs::write(proc_root.join("101/cmdline"), b"sleep\0").unwrap();
    fs::write(proc_root.join("102/stat"), "102 (proc) S 100 1 1\n").unwrap();
    fs::write(proc_root.join("102/cmdline"), b"worker\0").unwrap();

    let busy = find_busy_children(Some(100), &proc_root);
    assert_eq!(busy.len(), 1, "expected valid child worker 102, got {busy:?}");
    assert_eq!(busy[0].pid, 102);

    let _ = fs::remove_dir_all(&proc_root);
}
