//! TDD integration tests for multi-message `src_msg` / `src_msgs` attribution in `pure-patrol`.
//! Covers single `src_msg`, comma-separated `src_msg`, `discord:` prefix normalization,
//! `src_msgs` JSON arrays, `set`/`link_msg` events on `done` tasks, fail-closed retention of
//! unlogged nearby messages, substring non-matching, and `--selftest` coverage.

use pure_patrol::{
    MAX_SRC_MSGS, UnloggedFilterConfig, check_unlogged_owner_tasks_with_config,
    load_logged_src_msgs, load_unlogged_filter_config, normalize_src_msg_id, parse_iso_epoch,
    parse_logged_src_msgs_str,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-patrol-multi-src-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn normalize_src_msg_id_strips_single_discord_prefix_and_rejects_empty() {
    assert_eq!(normalize_src_msg_id("1001").as_deref(), Some("1001"));
    assert_eq!(normalize_src_msg_id("  1001  ").as_deref(), Some("1001"));
    assert_eq!(normalize_src_msg_id("discord:1002").as_deref(), Some("1002"));
    assert_eq!(normalize_src_msg_id("DISCORD: 1003 ").as_deref(), Some("1003"));
    assert_eq!(normalize_src_msg_id(""), None);
    assert_eq!(normalize_src_msg_id("   "), None);
    assert_eq!(normalize_src_msg_id("discord:"), None);
    assert_eq!(normalize_src_msg_id("DISCORD:   "), None);
    // 3-way parity with pure-tasks.py & pure-fsm: reject nested prefix, commas, spaces, slashes, >80 chars, secrets/IPs
    assert_eq!(normalize_src_msg_id("discord:discord:1004"), None);
    assert_eq!(normalize_src_msg_id("a,b"), None);
    assert_eq!(normalize_src_msg_id("bad id"), None);
    assert_eq!(normalize_src_msg_id("bad/slash"), None);
    assert_eq!(normalize_src_msg_id(&"x".repeat(81)), None);
    assert_eq!(normalize_src_msg_id(&"x".repeat(80)).as_deref(), Some("x".repeat(80).as_str()));
    let priv_ip = ["10", "0", "0", "1"].join(".");
    let priv_ip_dot = format!("{priv_ip}.");
    let fake_sk = ["sk", "AbCdEfGhIjKlMnOpQrStUvWx"].join("-");
    let fake_xoxb = ["xoxb", "1234567890-abcdef123456"].join("-");
    let fake_3seg = ["A123456789012345", "abcd", "B123456789012345"].join(".");
    assert_eq!(normalize_src_msg_id(&priv_ip), None);
    assert_eq!(normalize_src_msg_id(&priv_ip_dot), None);
    assert_eq!(normalize_src_msg_id(&fake_sk), None);
    assert_eq!(normalize_src_msg_id(&fake_xoxb), None);
    assert_eq!(normalize_src_msg_id(&fake_3seg), None);
}

#[test]
fn parse_logged_src_msgs_enforces_max_src_msgs_per_event_and_rejects_bad_array_items() {
    let over: String = (0..=MAX_SRC_MSGS)
        .map(|i| format!("\"m{i:03}\""))
        .collect::<Vec<_>>()
        .join(",");
    let ledger = format!(
        "{{\"op\":\"add\",\"id\":\"t-cap\",\"src_msgs\":[{over}]}}\n\
         {{\"op\":\"add\",\"id\":\"t-bad\",\"src_msgs\":[\"discord:discord:1004\",\"a,b\",\"bad id\",\"valid_ok\"]}}\n"
    );
    let logged = parse_logged_src_msgs_str(&ledger);
    assert!(logged.contains("m000"));
    assert!(logged.contains(&format!("m{:03}", MAX_SRC_MSGS - 1)));
    assert!(!logged.contains(&format!("m{:03}", MAX_SRC_MSGS)), "item beyond MAX_SRC_MSGS must not be registered");
    assert!(logged.contains("valid_ok"));
    assert!(!logged.contains("discord:1004"));
    assert!(!logged.contains("a,b"));
    assert!(!logged.contains("bad id"));
}

#[test]
fn parse_logged_src_msgs_handles_single_csv_prefix_array_and_link_msg_events() {
    let ledger = concat!(
        "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"single\",\"status\":\"open\",\"src_msg\":\"m_single\"}\n",
        "{\"op\":\"add\",\"id\":\"t2\",\"title\":\"csv\",\"status\":\"open\",\"src_msg\":\"m_csv_1, m_csv_2 , discord:m_csv_3\"}\n",
        "{\"op\":\"add\",\"id\":\"t3\",\"title\":\"pref\",\"status\":\"done\",\"src_msg\":\"DISCORD:m_pref\"}\n",
        "{\"op\":\"add\",\"id\":\"t4\",\"title\":\"arr\",\"status\":\"backlog\",\"src_msg\":\"m_arr_1\",\"src_msgs\":[\"m_arr_1\",\"discord:m_arr_2\",\"m_arr_3\"]}\n",
        "{\"op\":\"set\",\"event\":\"link_msg\",\"id\":\"t3\",\"src_msgs\":[\"m_link_1\",\"DISCORD: m_link_2\"]}\n",
        "{\"op\":\"add\",\"id\":\"t5\",\"title\":\"empty\",\"status\":\"backlog\",\"src_msg\":\"discord:\",\"src_msgs\":[\"\",\"   \",\"discord:\",123]}\n",
    );
    let logged = parse_logged_src_msgs_str(ledger);
    for expected in [
        "m_single",
        "m_csv_1",
        "m_csv_2",
        "m_csv_3",
        "m_pref",
        "m_arr_1",
        "m_arr_2",
        "m_arr_3",
        "m_link_1",
        "m_link_2",
    ] {
        assert!(logged.contains(expected), "missing {expected} in {logged:?}");
    }
    assert!(!logged.contains("discord:m_csv_3"));
    assert!(!logged.contains("m_csv_1, m_csv_2 , discord:m_csv_3"));
    assert!(!logged.contains(""));
    assert_eq!(logged.len(), 10, "unexpected extra entries: {logged:?}");
}

#[test]
fn unlogged_tasks_suppresses_all_linked_forms_and_retains_unlogged_fail_closed() {
    let td = temp_dir("e2e");
    let inbox = td.join("inbox.jsonl");
    let tasks = td.join("tasks.jsonl");
    let cfg = td.join("patrol.json");
    let now = parse_iso_epoch("2027-01-02T06:00:00Z").unwrap();

    fs::write(
        &inbox,
        concat!(
            "{\"id\":\"m_single\",\"ts\":\"2027-01-02T04:30:00Z\",\"author\":\"owner\",\"content\":\"幫我修這個問題\"}\n",
            // Separate real unlogged task sent only 1 second after m_single: MUST NOT be blindly suppressed!
            "{\"id\":\"m_1s_unlogged\",\"ts\":\"2027-01-02T04:30:01Z\",\"author\":\"owner\",\"content\":\"幫我確認設定檔\"}\n",
            // Separate real unlogged task sent 1 minute after m_single: MUST NOT be blindly suppressed!
            "{\"id\":\"m_nearby_unlogged\",\"ts\":\"2027-01-02T04:31:00Z\",\"author\":\"owner\",\"content\":\"順便幫我檢查磁碟空間\"}\n",
            "{\"id\":\"m_csv_1\",\"ts\":\"2027-01-02T04:32:00Z\",\"author\":\"owner\",\"content\":\"把左下角的圖標改掉\"}\n",
            "{\"id\":\"m_csv_2\",\"ts\":\"2027-01-02T04:33:00Z\",\"author\":\"owner\",\"content\":\"改成新版 logo\"}\n",
            "{\"id\":\"m_pref\",\"ts\":\"2027-01-02T04:34:00Z\",\"author\":\"owner\",\"content\":\"幫我優化啟動速度\"}\n",
            "{\"id\":\"m_arr_1\",\"ts\":\"2027-01-02T04:35:00Z\",\"author\":\"owner\",\"content\":\"全部都加進去\"}\n",
            "{\"id\":\"m_arr_2\",\"ts\":\"2027-01-02T04:36:00Z\",\"author\":\"owner\",\"content\":\"算重大更新幫我測試\"}\n",
            "{\"id\":\"m_link_1\",\"ts\":\"2027-01-02T04:37:00Z\",\"author\":\"owner\",\"content\":\"然後看有沒有 bug\"}\n",
            "{\"id\":\"m_link_2\",\"ts\":\"2027-01-02T04:38:00Z\",\"author\":\"owner\",\"content\":\"都搞好就推上去更新\"}\n",
            "{\"id\":\"m_ign_pref\",\"ts\":\"2027-01-02T04:39:00Z\",\"author\":\"owner\",\"content\":\"幫我查一下狀態\"}\n",
            // Negative substring guard: tasks.jsonl logs "123", NOT "99123456"!
            "{\"id\":\"99123456\",\"ts\":\"2027-01-02T04:40:00Z\",\"author\":\"owner\",\"content\":\"幫我確認這個獨立項目\"}\n",
        ),
    )
    .unwrap();

    fs::write(
        &tasks,
        concat!(
            "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"fix\",\"status\":\"open\",\"src_msg\":\"m_single\"}\n",
            "{\"op\":\"add\",\"id\":\"t2\",\"title\":\"csv\",\"status\":\"open\",\"src_msg\":\"m_csv_1,m_csv_2\"}\n",
            "{\"op\":\"add\",\"id\":\"t3\",\"title\":\"pref\",\"status\":\"done\",\"src_msg\":\"discord:m_pref\",\"evidence\":\"sha:1\"}\n",
            "{\"op\":\"add\",\"id\":\"t4\",\"title\":\"arr\",\"status\":\"open\",\"src_msg\":\"m_arr_1\",\"src_msgs\":[\"m_arr_1\",\"m_arr_2\"]}\n",
            "{\"op\":\"add\",\"id\":\"t5\",\"title\":\"sub\",\"status\":\"open\",\"src_msg\":\"123\"}\n",
            "{\"op\":\"set\",\"event\":\"link_msg\",\"id\":\"t3\",\"src_msgs\":[\"m_link_1\",\"discord:m_link_2\"]}\n",
        ),
    )
    .unwrap();

    fs::write(&cfg, "{\"ignored_msg_ids\":[\"discord:m_ign_pref\"]}\n").unwrap();

    let logged = load_logged_src_msgs(&tasks);
    assert!(logged.contains("m_link_1"));
    assert!(logged.contains("m_link_2"));
    assert!(logged.contains("m_csv_2"));
    assert!(logged.contains("m_pref"));

    let filter = load_unlogged_filter_config(Some(&cfg));
    let findings = check_unlogged_owner_tasks_with_config(&inbox, &tasks, now, 15.0, 24.0, &filter);
    let ids: Vec<&str> = findings.iter().map(|f| f.msg_id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["99123456", "m_nearby_unlogged", "m_1s_unlogged"],
        "only genuinely unlogged + non-substring IDs must remain flagged, got {findings:?}"
    );

    // Mutation check via CLI binary: before linking remaining 3 -> rc=1, count=3
    let bin = env!("CARGO_BIN_EXE_pure-patrol");
    let out_before = Command::new(bin)
        .args([
            "unlogged-tasks",
            "--inbox-file",
            inbox.to_str().unwrap(),
            "--tasks-file",
            tasks.to_str().unwrap(),
            "--config-file",
            cfg.to_str().unwrap(),
            "--min-age-min",
            "15",
            "--max-age-hours",
            "24",
            "--now-epoch",
            &format!("{now}"),
        ])
        .output()
        .unwrap();
    assert_eq!(out_before.status.code(), Some(1));
    let s_before = String::from_utf8(out_before.stdout).unwrap();
    assert!(s_before.contains("\"count\":3"), "out={s_before}");
    assert!(s_before.contains("m_1s_unlogged"), "out={s_before}");
    assert!(s_before.contains("m_nearby_unlogged"), "out={s_before}");
    assert!(s_before.contains("99123456"), "out={s_before}");

    // Link remaining 3 via link_msg event -> flips cleanly to rc=0, count=0!
    let mut updated = fs::read_to_string(&tasks).unwrap();
    updated.push_str(
        "{\"op\":\"set\",\"event\":\"link_msg\",\"id\":\"t1\",\"src_msgs\":[\"m_1s_unlogged\",\"m_nearby_unlogged\",\"99123456\"]}\n",
    );
    fs::write(&tasks, updated).unwrap();

    let out_after = Command::new(bin)
        .args([
            "unlogged-tasks",
            "--inbox-file",
            inbox.to_str().unwrap(),
            "--tasks-file",
            tasks.to_str().unwrap(),
            "--config-file",
            cfg.to_str().unwrap(),
            "--min-age-min",
            "15",
            "--max-age-hours",
            "24",
            "--now-epoch",
            &format!("{now}"),
        ])
        .output()
        .unwrap();
    assert_eq!(out_after.status.code(), Some(0));
    let s_after = String::from_utf8(out_after.stdout).unwrap();
    assert!(s_after.contains("\"count\":0"), "out={s_after}");

    // Verify without config (default filter), m_ign_pref is caught when not in tasks.jsonl
    let f_nocfg = check_unlogged_owner_tasks_with_config(
        &inbox,
        &tasks,
        now,
        15.0,
        24.0,
        &UnloggedFilterConfig::default(),
    );
    let ids_nocfg: Vec<&str> = f_nocfg.iter().map(|f| f.msg_id.as_str()).collect();
    assert_eq!(ids_nocfg, vec!["m_ign_pref"]);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn pure_patrol_selftest_covers_multi_src_msg() {
    let bin = env!("CARGO_BIN_EXE_pure-patrol");
    let out = Command::new(bin).arg("--selftest").output().unwrap();
    assert!(
        out.status.success(),
        "selftest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("SELFTEST_OK"), "stdout={stdout}");
    assert!(stdout.contains("multi_src_msg"), "stdout={stdout}");
}

#[cfg(unix)]
#[test]
fn load_logged_src_msgs_and_inbox_refuse_symlink_and_fifo() {
    use std::os::unix::fs::symlink;

    let td = temp_dir("fs-guards");
    let real_tasks = td.join("real-tasks.jsonl");
    fs::write(
        &real_tasks,
        "{\"op\":\"add\",\"id\":\"t1\",\"src_msg\":\"m1\"}\n",
    )
    .unwrap();
    let sym_tasks = td.join("sym-tasks.jsonl");
    symlink(&real_tasks, &sym_tasks).unwrap();
    assert!(
        load_logged_src_msgs(&sym_tasks).is_empty(),
        "symlink tasks.jsonl must be refused"
    );

    let fifo_tasks = td.join("fifo-tasks.jsonl");
    assert!(Command::new("mkfifo").arg(&fifo_tasks).status().unwrap().success());
    assert!(
        load_logged_src_msgs(&fifo_tasks).is_empty(),
        "FIFO tasks.jsonl must be refused without blocking"
    );

    let real_inbox = td.join("real-inbox.jsonl");
    fs::write(
        &real_inbox,
        "{\"id\":\"m1\",\"ts\":\"2027-01-02T04:30:00Z\",\"author\":\"owner\",\"content\":\"幫我修這個問題\"}\n",
    )
    .unwrap();
    let sym_inbox = td.join("sym-inbox.jsonl");
    symlink(&real_inbox, &sym_inbox).unwrap();
    let fifo_inbox = td.join("fifo-inbox.jsonl");
    assert!(Command::new("mkfifo").arg(&fifo_inbox).status().unwrap().success());

    let now = parse_iso_epoch("2027-01-02T06:00:00Z").unwrap();
    let empty_tasks = td.join("empty-tasks.jsonl");
    assert!(
        check_unlogged_owner_tasks_with_config(
            &sym_inbox,
            &empty_tasks,
            now,
            15.0,
            24.0,
            &UnloggedFilterConfig::default()
        )
        .is_empty(),
        "symlink inbox.jsonl must be refused"
    );
    assert!(
        check_unlogged_owner_tasks_with_config(
            &fifo_inbox,
            &empty_tasks,
            now,
            15.0,
            24.0,
            &UnloggedFilterConfig::default()
        )
        .is_empty(),
        "FIFO inbox.jsonl must be refused without blocking"
    );
    // Positive sanity: symlink tasks refused -> m1 on regular inbox is STILL flagged (fail-closed!)
    let f_sym_tasks = check_unlogged_owner_tasks_with_config(
        &real_inbox,
        &sym_tasks,
        now,
        15.0,
        24.0,
        &UnloggedFilterConfig::default(),
    );
    assert_eq!(f_sym_tasks.len(), 1);
    assert_eq!(f_sym_tasks[0].msg_id, "m1");

    let _ = fs::remove_dir_all(&td);
}
