use pure_common::time::civil_from_days;
use pure_common::waivers::parse_alert_waivers_json_with_today;
use pure_watch::{
    EventFilterDecision, JsonlCursor, UNLOGGED_DEDUP_SECS, WatchConfig, filter_chief_event,
    peek_unread_events, wait_for_event, wait_for_event_staged,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-watch-prefilter-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn append_line(path: &Path, line: &str) {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{line}").unwrap();
    f.flush().unwrap();
}

fn iso_day(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn base_cfg(dir: &Path, waivers_file: Option<PathBuf>) -> WatchConfig {
    WatchConfig {
        timeout_s: 0.15,
        interval_s: 0.05,
        coalesce_s: 0.0,
        coalesce_max_s: 0.0,
        discord_inbox: dir.join("d.jsonl"),
        discord_cursor: dir.join("d.cursor"),
        report_inbox: dir.join("r.jsonl"),
        report_cursor: dir.join("r.cursor"),
        events_file: dir.join("chief-events.jsonl"),
        events_cursor: dir.join("chief-events.cursor"),
        mail_dir: dir.join("mail"),
        mail_cursor: dir.join("mail.cursor"),
        waivers_file,
        no_filter: false,
        no_mail: true,
        compact: false,
    }
}

fn run_watch_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pure-watch"))
        .args(args)
        .output()
        .expect("spawn pure-watch")
}

#[test]
fn cli_active_warn_waiver_suppresses_logs_stderr_advances_cursor_and_does_not_spin() {
    let dir = temp_dir("waiver-cli-pos");
    let ev_file = dir.join("chief-events.jsonl");
    let ev_cur = dir.join("chief-events.cursor");
    let waivers = dir.join("waivers.json");
    let exp = iso_day(pure_common::waivers::today_utc_days() + 10);

    fs::write(
        &waivers,
        format!(
            r#"[{{"key":"temp:cpu","source":"node-a","reason":"Known cooling limit","expires_at":"{exp}"}}]"#
        ),
    )
    .unwrap();
    append_line(
        &ev_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"sa1","key":"temp:cpu","source":"node-a","level":"warn","detail":"SENSITIVE-PII-999"}"#,
    );

    let out1 = run_watch_cli(&[
        "wait-event",
        "--timeout",
        "0.2",
        "--interval",
        "0.05",
        "--no-mail",
        "--events-file",
        ev_file.to_str().unwrap(),
        "--events-cursor",
        ev_cur.to_str().unwrap(),
        "--waivers-file",
        waivers.to_str().unwrap(),
    ]);
    assert_eq!(out1.status.code(), Some(124));
    assert!(out1.stdout.is_empty(), "suppressed alert must not print to stdout");
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(stderr1.contains("temp:cpu"), "stderr missing key: {stderr1}");
    assert!(stderr1.contains("node-a"), "stderr missing source: {stderr1}");
    assert!(stderr1.contains("warn"), "stderr missing level: {stderr1}");
    assert!(
        stderr1.contains("Known cooling limit"),
        "stderr missing reason: {stderr1}"
    );
    assert!(
        !stderr1.contains("SENSITIVE-PII-999"),
        "stderr must not leak event detail: {stderr1}"
    );
    assert_eq!(
        JsonlCursor::load(&ev_cur).offset,
        fs::metadata(&ev_file).unwrap().len()
    );

    // Subsequent call must NOT re-read or re-log the suppressed alert.
    let out2 = run_watch_cli(&[
        "wait-event",
        "--timeout",
        "0.15",
        "--interval",
        "0.05",
        "--no-mail",
        "--events-file",
        ev_file.to_str().unwrap(),
        "--events-cursor",
        ev_cur.to_str().unwrap(),
        "--waivers-file",
        waivers.to_str().unwrap(),
    ]);
    assert_eq!(out2.status.code(), Some(124));
    assert!(out2.stdout.is_empty());
    assert!(
        out2.stderr.is_empty(),
        "subsequent wait must not re-log suppressed event: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // Fall through immediately to the next unwaived event.
    append_line(
        &ev_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"sa2","key":"temp:cpu","source":"node-a","level":"warn","detail":"waived2"}"#,
    );
    append_line(
        &ev_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"sa3","key":"disk:full","source":"node-a","level":"warn","detail":"unwaived"}"#,
    );
    let out3 = run_watch_cli(&[
        "wait-event",
        "--timeout",
        "1.0",
        "--interval",
        "0.05",
        "--no-mail",
        "--events-file",
        ev_file.to_str().unwrap(),
        "--events-cursor",
        ev_cur.to_str().unwrap(),
        "--waivers-file",
        waivers.to_str().unwrap(),
    ]);
    assert_eq!(out3.status.code(), Some(0));
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(stdout3.contains("sa3"), "expected immediate fallthrough to sa3: {stdout3}");
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(stderr3.contains("temp:cpu"), "expected suppression log for sa2: {stderr3}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn waiver_negative_cases_all_wake_fail_open() {
    let dir = temp_dir("waiver-neg");
    let today = pure_common::waivers::today_utc_days();
    let ok_exp = iso_day(today + 10);
    let expired = iso_day(today - 1);
    let far_future = iso_day(today + 400);

    let waivers_path = dir.join("waivers.json");
    fs::write(
        &waivers_path,
        format!(
            r#"[
  {{"key":"temp:cpu","source":"node-a","reason":"warn only default","expires_at":"{ok_exp}"}},
  {{"key":"temp:explicit","source":"node-a","levels":["warn"],"reason":"explicit warn","expires_at":"{ok_exp}"}},
  {{"key":"exp:key","source":"node-a","reason":"expired","expires_at":"{expired}"}},
  {{"key":"far:key","source":"node-a","reason":"too far","expires_at":"{far_future}"}},
  {{"key":"noreason:key","source":"node-a","expires_at":"{ok_exp}"}}
]"#
        ),
    )
    .unwrap();

    let cfg = base_cfg(&dir, Some(waivers_path));
    let cases = [
        ("bad_default", r#"{"event":"SYSTEM_ALERT","event_id":"n1","key":"temp:cpu","source":"node-a","level":"bad"}"#),
        ("error_default", r#"{"event":"SYSTEM_ALERT","event_id":"n2","key":"temp:cpu","source":"node-a","level":"error"}"#),
        ("crit_default", r#"{"event":"SYSTEM_ALERT","event_id":"n3","key":"temp:cpu","source":"node-a","level":"critical"}"#),
        ("crit_explicit", r#"{"event":"SYSTEM_ALERT","event_id":"n4","key":"temp:explicit","source":"node-a","level":"critical"}"#),
        ("wrong_source", r#"{"event":"SYSTEM_ALERT","event_id":"n5","key":"temp:cpu","source":"node-b","level":"warn"}"#),
        ("wrong_key", r#"{"event":"SYSTEM_ALERT","event_id":"n6","key":"mem:oom","source":"node-a","level":"warn"}"#),
        ("expired_waiver", r#"{"event":"SYSTEM_ALERT","event_id":"n7","key":"exp:key","source":"node-a","level":"warn"}"#),
        ("too_far_horizon", r#"{"event":"SYSTEM_ALERT","event_id":"n8","key":"far:key","source":"node-a","level":"warn"}"#),
        ("missing_reason", r#"{"event":"SYSTEM_ALERT","event_id":"n9","key":"noreason:key","source":"node-a","level":"warn"}"#),
        ("missing_key", r#"{"event":"SYSTEM_ALERT","event_id":"n10","source":"node-a","level":"warn"}"#),
        ("missing_level", r#"{"event":"SYSTEM_ALERT","event_id":"n11","key":"temp:cpu","source":"node-a"}"#),
    ];

    for (label, line) in cases {
        append_line(&cfg.events_file, line);
        let got = wait_for_event(&cfg);
        assert!(got.is_some(), "negative case '{label}' MUST wake: {line}");
    }

    // Malformed JSON file fails open and wakes matching alert.
    let bad_waivers = dir.join("bad.json");
    fs::write(&bad_waivers, "{not-json").unwrap();
    let cfg_bad = base_cfg(&dir, Some(bad_waivers));
    append_line(
        &cfg_bad.events_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"n12","key":"temp:cpu","source":"node-a","level":"warn"}"#,
    );
    assert!(wait_for_event(&cfg_bad).is_some(), "malformed waiver JSON MUST wake");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_no_filter_and_raw_bypass_waiver_and_unlogged_cooldown() {
    let dir = temp_dir("raw-bypass");
    let ev_file = dir.join("chief-events.jsonl");
    let ev_cur = dir.join("chief-events.cursor");
    let waivers = dir.join("waivers.json");
    let exp = iso_day(pure_common::waivers::today_utc_days() + 10);
    fs::write(
        &waivers,
        format!(
            r#"[{{"key":"temp:cpu","source":"node-a","reason":"muted","expires_at":"{exp}"}}]"#
        ),
    )
    .unwrap();

    // Seed waived SYSTEM_ALERT -> wakes under --no-filter.
    append_line(
        &ev_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"w1","key":"temp:cpu","source":"node-a","level":"warn"}"#,
    );
    let out_nf = run_watch_cli(&[
        "wait-event",
        "--timeout",
        "0.5",
        "--interval",
        "0.05",
        "--no-mail",
        "--no-filter",
        "--events-file",
        ev_file.to_str().unwrap(),
        "--events-cursor",
        ev_cur.to_str().unwrap(),
        "--waivers-file",
        waivers.to_str().unwrap(),
    ]);
    assert_eq!(out_nf.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_nf.stdout).contains("w1"));

    // Seed first unlogged_owner_task normally to populate unlogged_seen.
    append_line(
        &ev_file,
        r#"{"event":"PATROL_ALERT","event_id":"p1","fingerprint":"fp11111111111111111111111111111111111111","issues":[{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (10.0m)"]}]}"#,
    );
    let out_p1 = run_watch_cli(&[
        "wait-event",
        "--timeout",
        "0.5",
        "--interval",
        "0.05",
        "--no-mail",
        "--events-file",
        ev_file.to_str().unwrap(),
        "--events-cursor",
        ev_cur.to_str().unwrap(),
        "--waivers-file",
        waivers.to_str().unwrap(),
    ]);
    assert_eq!(out_p1.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_p1.stdout).contains("p1"));

    // Repeated msg_id with drifted fp/samples wakes under --raw alias.
    append_line(
        &ev_file,
        r#"{"event":"PATROL_ALERT","event_id":"p2","fingerprint":"fp22222222222222222222222222222222222222","issues":[{"kind":"unlogged_owner_task","msg_ids":["m1"],"samples":["m1 (25.0m)"]}]}"#,
    );
    let out_raw = run_watch_cli(&[
        "wait-event",
        "--timeout",
        "0.5",
        "--interval",
        "0.05",
        "--no-mail",
        "--raw",
        "--events-file",
        ev_file.to_str().unwrap(),
        "--events-cursor",
        ev_cur.to_str().unwrap(),
        "--waivers-file",
        waivers.to_str().unwrap(),
    ]);
    assert_eq!(out_raw.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_raw.stdout).contains("p2"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn patrol_unlogged_owner_task_cooldown_suppresses_repeats_subsets_and_reorders() {
    let dir = temp_dir("unlogged-dedup");
    let cfg = base_cfg(&dir, None);

    // First alert with [m1, m2] wakes.
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"u1","fingerprint":"1111111111111111111111111111111111111111","issues":[{"kind":"unlogged_owner_task","msg_ids":["m1","m2"],"samples":["m1 (15.0m)"],"age_min":15}]}"#,
    );
    let ev1 = wait_for_event(&cfg).expect("first unlogged_owner_task must wake");
    assert!(ev1.contains("u1"));

    // Reordered [m2, m1] with different event_id, fingerprint, drifted age_min/samples -> suppressed.
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"u2","fingerprint":"2222222222222222222222222222222222222222","issues":[{"kind":"unlogged_owner_task","msg_ids":["m2","m1"],"samples":["m1 (30.0m)"],"age_min":30}]}"#,
    );
    assert!(
        wait_for_event(&cfg).is_none(),
        "reordered same msg_ids must be suppressed within 6h"
    );

    // Subset [m2] within 6h -> suppressed and cursor advances.
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"u3","fingerprint":"3333333333333333333333333333333333333333","issues":[{"kind":"unlogged_owner_task","msg_ids":["m2"],"samples":["m2 (40.0m)"]}]}"#,
    );
    assert!(
        wait_for_event(&cfg).is_none(),
        "subset msg_ids must be suppressed within 6h"
    );
    assert_eq!(
        JsonlCursor::load(&cfg.events_cursor).offset,
        fs::metadata(&cfg.events_file).unwrap().len()
    );

    // ANY new msg_id [m2, m3] -> wakes!
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"u4","fingerprint":"4444444444444444444444444444444444444444","issues":[{"kind":"unlogged_owner_task","msg_ids":["m2","m3"],"samples":["m3 (5.0m)"]}]}"#,
    );
    let ev4 = wait_for_event(&cfg).expect("new msg_id m3 must wake");
    assert!(ev4.contains("u4"));

    // Mixed unlogged_owner_task + service_down -> ALWAYS wakes!
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"u5","fingerprint":"5555555555555555555555555555555555555555","issues":[{"kind":"unlogged_owner_task","msg_ids":["m1","m2"]},{"kind":"service_down","service":"discord"}]}"#,
    );
    let ev5 = wait_for_event(&cfg).expect("mixed service_down alert must wake");
    assert!(ev5.contains("u5"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_cursor_loads_cleanly_and_unlogged_seen_bounds_and_expires_after_6h() {
    let dir = temp_dir("cursor-bound-expiry");
    let cur_path = dir.join("chief-events.cursor");

    // Legacy cursor without unlogged_seen loads cleanly.
    fs::write(
        &cur_path,
        r#"{"last_patrol_fp":"abcdef0123456789","inode":42,"offset":128,"seen_ids":["e1"]}"#,
    )
    .unwrap();
    let mut cur = JsonlCursor::load(&cur_path);
    assert_eq!(cur.last_patrol_fp, "abcdef0123456789");
    assert_eq!(cur.inode, Some(42));
    assert_eq!(cur.offset, 128);
    assert_eq!(cur.seen_ids, vec!["e1"]);
    assert!(cur.unlogged_seen.is_empty());

    // Bound check: inserting 250 distinct msg_ids keeps only <= 200 newest entries.
    let base_ts = 1_700_000_000u64;
    for i in 0..250u64 {
        let ev = pure_watch::json::parse(&format!(
            r#"{{"event":"PATROL_ALERT","event_id":"b{i}","fingerprint":"fp{i}","issues":[{{"kind":"unlogged_owner_task","msg_ids":["msg_{i:03}"]}}]}}"#
        ))
        .unwrap();
        let d = filter_chief_event(&ev, &mut cur, &[], false, 20_000, base_ts + i);
        assert_eq!(d, EventFilterDecision::Wake);
        assert!(cur.unlogged_seen.len() <= 200);
    }
    assert_eq!(cur.unlogged_seen.len(), 200);
    assert!(!cur.unlogged_seen.contains_key("msg_000"));
    assert!(!cur.unlogged_seen.contains_key("msg_049"));
    assert!(cur.unlogged_seen.contains_key("msg_050"));
    assert!(cur.unlogged_seen.contains_key("msg_249"));

    // Save + reload preserves bounded unlogged_seen.
    cur.save(&cur_path).unwrap();
    let mut reloaded = JsonlCursor::load(&cur_path);
    assert_eq!(reloaded.unlogged_seen.len(), 200);

    // Repeat of msg_249 at +6h - 1s is still suppressed.
    assert_eq!(UNLOGGED_DEDUP_SECS, 6 * 3600);
    let rep_ev = pure_watch::json::parse(
        r#"{"event":"PATROL_ALERT","event_id":"rep1","fingerprint":"fp_rep1","issues":[{"kind":"unlogged_owner_task","msg_ids":["msg_249"]}]}"#,
    )
    .unwrap();
    let d_sup = filter_chief_event(
        &rep_ev,
        &mut reloaded,
        &[],
        false,
        20_000,
        base_ts + 249 + UNLOGGED_DEDUP_SECS - 1,
    );
    assert!(matches!(d_sup, EventFilterDecision::SuppressNotice(_)));

    // Repeat of msg_249 at exactly +6h wakes (and refreshes timestamp)!
    let rep_ev2 = pure_watch::json::parse(
        r#"{"event":"PATROL_ALERT","event_id":"rep2","fingerprint":"fp_rep2","issues":[{"kind":"unlogged_owner_task","msg_ids":["msg_249"]}]}"#,
    )
    .unwrap();
    let d_wake = filter_chief_event(
        &rep_ev2,
        &mut reloaded,
        &[],
        false,
        20_000,
        base_ts + 249 + UNLOGGED_DEDUP_SECS,
    );
    assert_eq!(d_wake, EventFilterDecision::Wake);

    // Direct midnight expiry check on filter_chief_event with explicit today_days.
    let mut w = Vec::new();
    let waivers = parse_alert_waivers_json_with_today(
        r#"[{"key":"temp:cpu","source":"node-a","reason":"tmp","expires_at":"2026-12-30"}]"#,
        &mut w,
        pure_common::time::parse_iso_date_days("2026-12-30").unwrap(),
    )
    .unwrap();
    let day_active = pure_common::time::parse_iso_date_days("2026-12-30").unwrap();
    let sa = pure_watch::json::parse(
        r#"{"event":"SYSTEM_ALERT","event_id":"m1","key":"temp:cpu","source":"node-a","level":"warn"}"#,
    )
    .unwrap();
    let mut c2 = JsonlCursor {
        unlogged_seen: BTreeMap::new(),
        ..JsonlCursor::default()
    };
    assert!(matches!(
        filter_chief_event(&sa, &mut c2, &waivers, false, day_active, base_ts),
        EventFilterDecision::SuppressNotice(_)
    ));
    assert_eq!(
        filter_chief_event(&sa, &mut c2, &waivers, false, day_active + 1, base_ts),
        EventFilterDecision::Wake
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn peek_unread_events_filters_identically_without_mutating_cursor() {
    let dir = temp_dir("peek-readonly");
    let waivers = dir.join("waivers.json");
    let exp = iso_day(pure_common::waivers::today_utc_days() + 10);
    fs::write(
        &waivers,
        format!(
            r#"[{{"key":"temp:cpu","source":"node-a","reason":"muted","expires_at":"{exp}"}}]"#
        ),
    )
    .unwrap();
    let cfg = base_cfg(&dir, Some(waivers));

    // Seed cursor with unlogged_seen=["m1"] and initial offset=0.
    let mut seed_cur = JsonlCursor::default();
    let now_ts = pure_common::time::now_ts() as u64;
    seed_cur.unlogged_seen.insert("m1".to_string(), now_ts);
    seed_cur.save(&cfg.events_cursor).unwrap();
    let cur_bytes_before = fs::read(&cfg.events_cursor).unwrap();

    append_line(
        &cfg.events_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"pk1","key":"temp:cpu","source":"node-a","level":"warn"}"#,
    );
    append_line(
        &cfg.events_file,
        r#"{"event":"PATROL_ALERT","event_id":"pk2","fingerprint":"pkfp2","issues":[{"kind":"unlogged_owner_task","msg_ids":["m1"]}]}"#,
    );
    append_line(
        &cfg.events_file,
        r#"{"event":"SYSTEM_ALERT","event_id":"pk3","key":"disk:full","source":"node-a","level":"warn"}"#,
    );

    let preview = peek_unread_events(&cfg);
    assert_eq!(preview.len(), 1);
    assert!(preview[0].contains("pk3"), "got {preview:?}");

    // Cursor file on disk MUST be completely unchanged after peek_unread_events.
    assert_eq!(fs::read(&cfg.events_cursor).unwrap(), cur_bytes_before);

    // wait_for_event_staged returns the exact same event pk3.
    let staged = wait_for_event_staged(&cfg, Some(Instant::now() + Duration::from_secs(1)), None)
        .expect("staged must return pk3");
    assert_eq!(staged.payload, preview[0]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unlogged_seen_future_and_saturated_timestamps_fail_open_and_load_caps() {
    let dir = temp_dir("future-ts");
    let cur_path = dir.join("chief-events.cursor");
    let now_ts = 1_700_000_000u64;

    // Seed future (+120s, beyond +60s skew grace) and saturated (u64::MAX) timestamps.
    let mut cur = JsonlCursor::default();
    cur.unlogged_seen.insert("fut_msg".to_string(), now_ts + 120);
    cur.unlogged_seen.insert("sat_msg".to_string(), u64::MAX);
    cur.unlogged_seen.insert("skew_ok".to_string(), now_ts + 30);

    let ev_fut = pure_watch::json::parse(
        r#"{"event":"PATROL_ALERT","event_id":"f1","fingerprint":"fp_f1","issues":[{"kind":"unlogged_owner_task","msg_ids":["fut_msg"]}]}"#,
    )
    .unwrap();
    assert_eq!(
        filter_chief_event(&ev_fut, &mut cur, &[], false, 20_000, now_ts),
        EventFilterDecision::Wake,
        "future timestamp beyond skew grace must fail open"
    );
    assert!(
        !cur.unlogged_seen.contains_key("sat_msg"),
        "u64::MAX timestamp must be pruned"
    );
    assert_eq!(
        cur.unlogged_seen.get("fut_msg").copied(),
        Some(now_ts),
        "future entry must be reset to now_ts on wake"
    );
    assert_eq!(
        cur.unlogged_seen.get("skew_ok").copied(),
        Some(now_ts + 30),
        "small clock skew (+30s) must remain active"
    );

    // Loading a bloated cursor JSON caps unlogged_seen to 200 newest entries immediately.
    let mut obj = String::from(r#"{"inode":1,"offset":0,"seen_ids":[],"unlogged_seen":{"#);
    for i in 0..240u64 {
        if i > 0 {
            obj.push(',');
        }
        obj.push_str(&format!("\"k{i:03}\":{}", now_ts + i));
    }
    obj.push_str("}}");
    fs::write(&cur_path, obj).unwrap();
    let loaded = JsonlCursor::load(&cur_path);
    assert_eq!(loaded.unlogged_seen.len(), 200);
    assert!(!loaded.unlogged_seen.contains_key("k000"));
    assert!(loaded.unlogged_seen.contains_key("k040"));
    assert!(loaded.unlogged_seen.contains_key("k239"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_log_field_handles_multibyte_utf8_and_strips_esc_cr_lf() {
    let dir = temp_dir("sanitize-utf8");
    let waivers = dir.join("waivers.json");
    let exp = iso_day(pure_common::waivers::today_utc_days() + 10);
    let nasty_reason = format!("風扇限制\u{001b}[31m\r\n{}", "壓".repeat(100));
    let waiver_json = format!(
        r#"[{{"key":"temp:cpu","source":"node-a","reason":"{}","expires_at":"{exp}"}}]"#,
        nasty_reason
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\u{001b}', "\\u001b")
            .replace('\r', "\\r")
            .replace('\n', "\\n")
    );
    fs::write(&waivers, waiver_json).unwrap();

    let mut w = Vec::new();
    let parsed = parse_alert_waivers_json_with_today(
        &fs::read_to_string(&waivers).unwrap(),
        &mut w,
        pure_common::waivers::today_utc_days(),
    )
    .unwrap();
    assert!(w.is_empty());

    let ev = pure_watch::json::parse(
        r#"{"event":"SYSTEM_ALERT","event_id":"s1","key":"temp:cpu","source":"node-a","level":"warn"}"#,
    )
    .unwrap();
    let mut cur = JsonlCursor::default();
    let decision = filter_chief_event(
        &ev,
        &mut cur,
        &parsed,
        false,
        pure_common::waivers::today_utc_days(),
        1_700_000_000,
    );
    let EventFilterDecision::SuppressNotice(msg) = decision else {
        panic!("expected SuppressNotice, got {decision:?}");
    };
    assert!(!msg.contains('\u{001b}'), "ESC leaked: {msg:?}");
    assert!(!msg.contains('\r'), "CR leaked: {msg:?}");
    assert!(!msg.contains('\n'), "LF leaked: {msg:?}");
    assert!(msg.contains("風扇限制"), "UTF-8 prefix lost: {msg}");
    assert!(msg.ends_with("..."), "expected truncation ellipsis: {msg}");

    let _ = fs::remove_dir_all(&dir);
}
