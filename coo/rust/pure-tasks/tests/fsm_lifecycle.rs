//! Integration tests for `pure-tasks` CLI lifecycle, FSM v1 parity, OpenSpec fields,
//! `accept`, `link-msg`, `plan-waves`, and 8-way concurrency.

use pure_common::json::parse_strict;
use pure_tasks::storage::create_canonical_temp_dir;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Barrier};
use std::thread;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pure-tasks")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("spawn pure-tasks")
}

fn run_cli_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).env("NO_COLOR", "1");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn pure-tasks")
}

fn stdout_str(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).expect("utf8 stdout")
}

fn stderr_str(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).expect("utf8 stderr")
}

fn write_jsonl(path: &Path, lines: &[&str], trailing_nl: bool) {
    let mut body = lines.join("\n");
    if trailing_nl && !lines.is_empty() {
        body.push('\n');
    }
    fs::write(path, body.as_bytes()).unwrap();
}

#[test]
fn global_ledger_before_after_and_env_plus_full_fsm_lifecycle() {
    let root = create_canonical_temp_dir("pt-lifecycle").unwrap();
    let ledger = root.join("tasks.jsonl");
    let led = ledger.to_str().unwrap();
    let t0 = 1_800_000_000u64;

    // 1. --ledger BEFORE subcommand
    let r1 = run_cli(&[
        "--ledger",
        led,
        "add",
        "--id",
        "t1",
        "--title",
        "Core lifecycle",
        "--repo",
        "Pure",
        "--status",
        "backlog",
        "--priority",
        "p1",
        "--why",
        "core fsm",
        "--falsification",
        "mode1-6",
        "--now",
        &t0.to_string(),
    ]);
    assert_eq!(r1.status.code(), Some(0), "{}", stderr_str(&r1));
    assert_eq!(stdout_str(&r1).trim(), "ADDED t1 status=backlog");

    // 2. --ledger AFTER subcommand
    let r2 = run_cli(&[
        "add",
        "--ledger",
        led,
        "--id",
        "t2",
        "--title",
        "Blocked by review",
        "--repo",
        "pure",
        "--status",
        "backlog",
        "--priority",
        "p0",
        "--now",
        &(t0 + 1).to_string(),
    ]);
    assert_eq!(r2.status.code(), Some(0), "{}", stderr_str(&r2));

    // 3. PURE_TASKS_LEDGER env fallback
    let r3 = run_cli_env(
        &[
            "add",
            "--id",
            "t3",
            "--title",
            "Other repo",
            "--repo",
            "other",
            "--status",
            "backlog",
            "--priority",
            "p3",
            "--now",
            &(t0 + 2).to_string(),
        ],
        &[("PURE_TASKS_LEDGER", led)],
    );
    assert_eq!(r3.status.code(), Some(0), "{}", stderr_str(&r3));

    // Duplicate ID -> rc=1
    let r_dup = run_cli(&["add", "--ledger", led, "--id", "t1", "--title", "Dup", "--status", "backlog"]);
    assert_eq!(r_dup.status.code(), Some(1));

    // Illegal: backlog -> review
    assert_eq!(run_cli(&["submit-review", "--ledger", led, "--id", "t1"]).status.code(), Some(2));
    assert_eq!(run_cli(&["set", "--ledger", led, "--id", "t1", "--status", "review"]).status.code(), Some(2));

    // Claim -> submit-review (holds WIP=1 lock on normalized repo `pure`)
    assert_eq!(
        run_cli(&["claim", "--ledger", led, "--id", "t1", "--owner", "w1", "--ttl", "300", "--now", &t0.to_string()]).status.code(),
        Some(0)
    );
    // Another worker cannot steal active lease
    assert_eq!(
        run_cli(&["claim", "--ledger", led, "--id", "t1", "--owner", "w2", "--ttl", "300", "--now", &(t0 + 5).to_string()]).status.code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&["submit-review", "--ledger", led, "--id", "t1", "--now", &(t0 + 10).to_string()]).status.code(),
        Some(0)
    );

    // WIP=1 enforced across case-insensitive repo while in `review`
    assert_eq!(run_cli(&["promote", "--ledger", led, "--id", "t2"]).status.code(), Some(2));
    assert_eq!(run_cli(&["claim", "--ledger", led, "--id", "t2", "--owner", "w2"]).status.code(), Some(2));
    assert_eq!(
        run_cli(&["add", "--ledger", led, "--id", "t2-open", "--title", "Conflict", "--repo", "PURE", "--status", "open"]).status.code(),
        Some(2)
    );
    let dec_rev = parse_strict(&stdout_str(&run_cli(&["next", "--ledger", led, "--now", &(t0 + 10).to_string(), "--json"]))).unwrap();
    assert_eq!(dec_rev.as_object().unwrap()["next_ready"].as_str(), Some("t3"));

    // Illegal: review -> open, approve without evidence
    assert_eq!(run_cli(&["promote", "--ledger", led, "--id", "t1"]).status.code(), Some(2));
    assert_eq!(run_cli(&["approve", "--ledger", led, "--id", "t1"]).status.code(), Some(2));

    // 3 rejections -> blocked_owner with exponential backoff 60, 120, None
    assert_eq!(
        run_cli(&["reject", "--ledger", led, "--id", "t1", "--reason", "miss test", "--now", &(t0 + 20).to_string()]).status.code(),
        Some(0)
    );
    let s1 = parse_strict(&stdout_str(&run_cli(&["show", "--ledger", led, "t1", "--json"]))).unwrap();
    assert_eq!(s1.as_object().unwrap()["status"].as_str(), Some("backlog"));
    assert_eq!(s1.as_object().unwrap()["attempts"].as_u64_exact(), Some(1));
    assert_eq!(s1.as_object().unwrap()["retry_after"].as_u64_exact(), Some(t0 + 80));

    assert_eq!(run_cli(&["claim", "--ledger", led, "--id", "t1", "--owner", "w1", "--now", &(t0 + 100).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["submit-review", "--ledger", led, "--id", "t1", "--now", &(t0 + 110).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["reject", "--ledger", led, "--id", "t1", "--reason", "flake", "--now", &(t0 + 120).to_string()]).status.code(), Some(0));

    assert_eq!(run_cli(&["claim", "--ledger", led, "--id", "t1", "--owner", "w1", "--now", &(t0 + 300).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["submit-review", "--ledger", led, "--id", "t1", "--now", &(t0 + 310).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["reject", "--ledger", led, "--id", "t1", "--reason", "still bad", "--now", &(t0 + 320).to_string()]).status.code(), Some(0));
    let s3 = parse_strict(&stdout_str(&run_cli(&["show", "--ledger", led, "t1", "--json"]))).unwrap();
    assert_eq!(s3.as_object().unwrap()["status"].as_str(), Some("blocked_owner"));
    assert_eq!(s3.as_object().unwrap()["attempts"].as_u64_exact(), Some(3));
    assert!(s3.as_object().unwrap()["retry_after"].as_u64_exact().is_none());

    // Unblock resets attempts=0 -> promote -> submit-review -> approve -> reopen -> complete -> reopen -> drop
    assert_eq!(run_cli(&["unblock", "--ledger", led, "--id", "t1", "--to", "backlog", "--now", &(t0 + 400).to_string()]).status.code(), Some(0));
    let su = parse_strict(&stdout_str(&run_cli(&["show", "--ledger", led, "t1", "--json"]))).unwrap();
    assert_eq!(su.as_object().unwrap()["attempts"].as_u64_exact(), Some(0));

    assert_eq!(run_cli(&["promote", "--ledger", led, "--id", "t1", "--now", &(t0 + 410).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["submit-review", "--ledger", led, "--id", "t1", "--now", &(t0 + 420).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["approve", "--ledger", led, "--id", "t1", "--evidence", "pr:42", "--now", &(t0 + 430).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["submit-review", "--ledger", led, "--id", "t1"]).status.code(), Some(2));

    assert_eq!(run_cli(&["reopen", "--ledger", led, "--id", "t1", "--to", "backlog", "--reason", "regression", "--now", &(t0 + 440).to_string()]).status.code(), Some(0));
    let sre = parse_strict(&stdout_str(&run_cli(&["show", "--ledger", led, "t1", "--json"]))).unwrap();
    assert_eq!(sre.as_object().unwrap()["evidence"].as_str(), Some(""));
    assert_eq!(sre.as_object().unwrap()["attempts"].as_u64_exact(), Some(0));

    assert_eq!(run_cli(&["complete", "--ledger", led, "--id", "t1"]).status.code(), Some(2));
    assert_eq!(run_cli(&["complete", "--ledger", led, "--id", "t1", "--evidence", "sha:abc", "--now", &(t0 + 450).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["reopen", "--ledger", led, "--id", "t1", "--to", "open", "--now", &(t0 + 460).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["drop", "--ledger", led, "--id", "t1"]).status.code(), Some(2));
    assert_eq!(run_cli(&["drop", "--ledger", led, "--id", "t1", "--evidence", "superseded:t3", "--now", &(t0 + 470).to_string()]).status.code(), Some(0));

    let chk = run_cli(&["check", "--ledger", led, "--now", &(t0 + 480).to_string(), "--json"]);
    assert_eq!(chk.status.code(), Some(0), "{}", stdout_str(&chk));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn lease_expiry_cycles_corrupt_tail_clock_skew_and_8way_race() {
    let root = create_canonical_temp_dir("pt-modes").unwrap();
    let t0 = 1_800_000_000u64;

    // 1. Cycle rejection & >16 deps
    let l_cyc = root.join("cyc.jsonl");
    let lc = l_cyc.to_str().unwrap();
    assert_eq!(run_cli(&["add", "--ledger", lc, "--id", "self", "--title", "S", "--status", "backlog", "--blocked-by", "self"]).status.code(), Some(2));
    assert!(!l_cyc.exists());
    assert_eq!(run_cli(&["add", "--ledger", lc, "--id", "a", "--title", "A", "--status", "backlog"]).status.code(), Some(0));
    assert_eq!(run_cli(&["add", "--ledger", lc, "--id", "b", "--title", "B", "--status", "backlog", "--blocked-by", "a"]).status.code(), Some(0));
    assert_eq!(run_cli(&["add", "--ledger", lc, "--id", "c", "--title", "C", "--status", "backlog", "--depends-on", "b"]).status.code(), Some(0));
    let before = fs::read(&l_cyc).unwrap();
    assert_eq!(run_cli(&["set", "--ledger", lc, "--id", "a", "--status", "backlog", "--depends-on", "c"]).status.code(), Some(2));
    assert_eq!(fs::read(&l_cyc).unwrap(), before);
    let many_deps = (0..17).map(|i| format!("d{i}")).collect::<Vec<_>>().join(",");
    assert_eq!(run_cli(&["add", "--ledger", lc, "--id", "m", "--title", "M", "--status", "backlog", "--depends-on", &many_deps]).status.code(), Some(2));

    // 2. Lease expiry & 3-strike blocked_owner + legacy unleased untouched
    let l_lease = root.join("lease.jsonl");
    let ll = l_lease.to_str().unwrap();
    assert_eq!(run_cli(&["add", "--ledger", ll, "--id", "t-exp", "--title", "L", "--repo", "r1", "--status", "backlog"]).status.code(), Some(0));
    assert_eq!(run_cli(&["add", "--ledger", ll, "--id", "t-leg", "--title", "U", "--repo", "r2", "--status", "open"]).status.code(), Some(0));
    assert_eq!(run_cli(&["claim", "--ledger", ll, "--id", "t-exp", "--owner", "w1", "--ttl", "30", "--now", &t0.to_string()]).status.code(), Some(2));
    assert_eq!(run_cli(&["claim", "--ledger", ll, "--id", "t-exp", "--owner", "w1", "--ttl", "60", "--now", &t0.to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["expire-lease", "--ledger", ll, "--id", "t-exp", "--now", &(t0 + 59).to_string()]).status.code(), Some(2));
    let chk_exp = run_cli(&["check", "--ledger", ll, "--now", &(t0 + 61).to_string(), "--json"]);
    assert_eq!(chk_exp.status.code(), Some(1));
    assert!(stdout_str(&chk_exp).contains("t-exp"));
    assert_eq!(run_cli(&["expire-lease", "--ledger", ll, "--id", "t-exp", "--now", &(t0 + 61).to_string()]).status.code(), Some(0));
    assert_eq!(run_cli(&["expire-lease", "--ledger", ll, "--id", "t-leg", "--now", &(t0 + 9999).to_string()]).status.code(), Some(2));

    // 3. Corrupt tail & missing trailing newline refuse append without mutating
    let l_nonl = root.join("nonl.jsonl");
    let raw_nonl = r#"{"op":"add","id":"t1","title":"ok","status":"backlog","ts":"2027-01-02T00:00:00Z"}"#;
    fs::write(&l_nonl, raw_nonl).unwrap();
    assert_eq!(run_cli(&["check", "--ledger", l_nonl.to_str().unwrap(), "--json"]).status.code(), Some(1));
    assert_eq!(run_cli(&["set", "--ledger", l_nonl.to_str().unwrap(), "--id", "t1", "--status", "open"]).status.code(), Some(2));
    assert_eq!(fs::read_to_string(&l_nonl).unwrap(), raw_nonl);

    // 4. Clock skew: backward 2h holds retry_wait, garbage retry_after fails closed
    let l_skew = root.join("skew.jsonl");
    write_jsonl(
        &l_skew,
        &[
            &format!("{{\"op\":\"add\",\"id\":\"t-skew\",\"title\":\"S\",\"status\":\"backlog\",\"repo\":\"r1\",\"priority\":\"p0\",\"retry_after\":{},\"ts\":\"2027-01-15T08:00:00Z\"}}", t0 + 60),
            "{\"op\":\"add\",\"id\":\"t-garb\",\"title\":\"G\",\"status\":\"backlog\",\"repo\":\"r2\",\"priority\":\"p0\",\"retry_after\":\"bad-ts\",\"ts\":\"2027-01-15T08:00:00Z\"}",
            "{\"op\":\"add\",\"id\":\"t-ok\",\"title\":\"OK\",\"status\":\"backlog\",\"repo\":\"r3\",\"priority\":\"p3\",\"ts\":\"2027-01-15T08:01:00Z\"}",
        ],
        true,
    );
    let r_next = run_cli(&["next", "--ledger", l_skew.to_str().unwrap(), "--now", &(t0 - 7200).to_string(), "--json"]);
    assert_eq!(r_next.status.code(), Some(0));
    let dec = parse_strict(&stdout_str(&r_next)).unwrap();
    assert_eq!(dec.as_object().unwrap()["next_ready"].as_str(), Some("t-ok"));
    let r_chk = run_cli(&["check", "--ledger", l_skew.to_str().unwrap(), "--now", &(t0 - 7200).to_string(), "--json"]);
    assert_eq!(r_chk.status.code(), Some(1));
    assert!(stdout_str(&r_chk).contains("t-garb"));

    // 5. 8-way concurrent claim race -> exact 1 winner, 7 rc=2 losers, zero corruption
    let l_race = root.join("race.jsonl");
    let lr = l_race.to_str().unwrap().to_string();
    assert_eq!(
        run_cli(&["add", "--ledger", &lr, "--id", "t-race", "--title", "Race", "--repo", "pure", "--status", "backlog"]).status.code(),
        Some(0)
    );
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let b = Arc::clone(&barrier);
            let path = lr.clone();
            thread::spawn(move || {
                b.wait();
                let out = run_cli(&[
                    "claim",
                    "--ledger",
                    &path,
                    "--id",
                    "t-race",
                    "--owner",
                    &format!("worker-{i}"),
                    "--ttl",
                    "300",
                ]);
                out.status.code().unwrap_or(-1)
            })
        })
        .collect();
    let codes: Vec<i32> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(codes.iter().filter(|&&c| c == 0).count(), 1, "codes={codes:?}");
    assert_eq!(codes.iter().filter(|&&c| c == 2).count(), 7, "codes={codes:?}");
    let race_chk = run_cli(&["check", "--ledger", &lr, "--json"]);
    assert_eq!(race_chk.status.code(), Some(0), "{}", stdout_str(&race_chk));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn openspec_flags_accept_subcommand_plan_waves_and_link_msg_inbox_u2028() {
    let root = create_canonical_temp_dir("pt-openspec").unwrap();
    let ledger = root.join("tasks.jsonl");
    let led = ledger.to_str().unwrap();
    let inbox = root.join("inbox.jsonl");
    let inb = inbox.to_str().unwrap();
    let t0 = 1_800_000_000u64;

    // 1. Add with OpenSpec flags + reject invalid ADR-0000
    assert_eq!(
        run_cli(&["add", "--ledger", led, "--id", "bad-adr", "--title", "Bad", "--status", "backlog", "--adr", "ADR-0000"]).status.code(),
        Some(2)
    );
    let r_add = run_cli(&[
        "add",
        "--ledger",
        led,
        "--id",
        "os-1",
        "--title",
        "OpenSpec feature",
        "--repo",
        "pure",
        "--status",
        "backlog",
        "--goal",
        "Replace Python CLI",
        "--scope",
        "coo/rust/pure-tasks",
        "--accept",
        "Zero external deps",
        "--acceptance",
        "Clippy clean",
        "--adr",
        "ADR-0001",
        "--now",
        &t0.to_string(),
    ]);
    assert_eq!(r_add.status.code(), Some(0), "{}", stderr_str(&r_add));

    // 2. `accept` subcommand: add + done + out-of-range + secret redaction
    let fake_sk = ["sk", "-", "ACCEPT_SECRET_0123456789"].concat();
    let r_acc = run_cli(&[
        "accept",
        "--ledger",
        led,
        "--id",
        "os-1",
        "--done",
        "1",
        "--add",
        &format!("No leak {fake_sk}"),
        "--json",
        "--now",
        &(t0 + 5).to_string(),
    ]);
    assert_eq!(r_acc.status.code(), Some(0), "{}", stderr_str(&r_acc));
    assert!(!stdout_str(&r_acc).contains(&fake_sk));
    assert!(stdout_str(&r_acc).contains("\"done\":1,\"total\":3"));

    // Out-of-range index -> rc=2
    assert_eq!(
        run_cli(&["accept", "--ledger", led, "--id", "os-1", "--done", "99"]).status.code(),
        Some(2)
    );
    // Undone toggle via `set --accept-undone` + clearing goal with ""
    assert_eq!(
        run_cli(&[
            "set",
            "--ledger",
            led,
            "--id",
            "os-1",
            "--accept-undone",
            "1",
            "--accept-done",
            "2",
            "--goal",
            "",
            "--adr",
            "ADR-0002",
            "--now",
            &(t0 + 10).to_string(),
        ]).status.code(),
        Some(0)
    );
    let show_j = parse_strict(&stdout_str(&run_cli(&["show", "--ledger", led, "os-1", "--json"]))).unwrap();
    let obj = show_j.as_object().unwrap();
    assert!(obj["goal"].as_str().is_none());
    assert_eq!(obj["adr_ref"].as_str(), Some("ADR-0002"));
    let acc_arr = obj["acceptance"].as_array().unwrap();
    assert_eq!(acc_arr.len(), 3);
    assert_eq!(acc_arr[0].as_object().unwrap()["done"].as_bool(), Some(false));
    assert_eq!(acc_arr[1].as_object().unwrap()["done"].as_bool(), Some(true));

    // 3. plan-waves atomicity, WIP downgrade, and collision rollback
    let r_pw = run_cli(&[
        "plan-waves",
        "--ledger",
        led,
        "--prefix",
        "feat",
        "--repo",
        "pure",
        "--wave",
        "Wave A::foundation",
        "--wave",
        "Wave B::cutover",
        "--json",
        "--now",
        &(t0 + 20).to_string(),
    ]);
    assert_eq!(r_pw.status.code(), Some(0), "{}", stderr_str(&r_pw));
    let pw_j = parse_strict(&stdout_str(&r_pw)).unwrap();
    assert_eq!(pw_j.as_object().unwrap()["waves"].as_array().unwrap()[0].as_object().unwrap()["status"].as_str(), Some("open"));
    assert_eq!(pw_j.as_object().unwrap()["waves"].as_array().unwrap()[1].as_object().unwrap()["status"].as_str(), Some("backlog"));

    // Second plan-waves on same repo auto-downgrades Wave A to backlog due to WIP=1!
    let r_pw2 = run_cli(&[
        "plan-waves",
        "--ledger",
        led,
        "--prefix",
        "feat2",
        "--repo",
        "pure",
        "--wave",
        "W1::a",
        "--wave",
        "W2::b",
        "--json",
        "--now",
        &(t0 + 21).to_string(),
    ]);
    assert_eq!(r_pw2.status.code(), Some(0), "{}", stderr_str(&r_pw2));
    let pw2_j = parse_strict(&stdout_str(&r_pw2)).unwrap();
    assert_eq!(pw2_j.as_object().unwrap()["waves"].as_array().unwrap()[0].as_object().unwrap()["status"].as_str(), Some("backlog"));

    // Collision rollback -> rc=1, zero bytes appended
    let before_col = fs::read(&ledger).unwrap();
    let r_col = run_cli(&[
        "plan-waves",
        "--ledger",
        led,
        "--prefix",
        "feat",
        "--repo",
        "pure",
        "--wave",
        "Dup1::a",
        "--wave",
        "Dup2::b",
    ]);
    assert_eq!(r_col.status.code(), Some(1));
    assert_eq!(fs::read(&ledger).unwrap(), before_col);

    // 4. link-msg with U+2028/U+2029 inbox + check --inbox + idempotent no-op
    let raw_inbox = concat!(
        "{\"id\":\"u1\",\"ts\":\"2027-01-02T04:00:00Z\",\"content\":\"a\"}\n",
        "{\"id\":\"u2\",\"ts\":\"2027-01-02T04:05:00Z\",\"content\":\"has\u{2028}sep and\u{2029}para\"}\n",
        "{\"id\":true,\"ts\":\"2027-01-02T04:06:00Z\",\"content\":\"bool ignored\"}\n",
        "{\"id\":[\"bad\"],\"ts\":\"2027-01-02T04:07:00Z\",\"content\":\"list ignored\"}\n",
        "{\"id\":\"u3\",\"ts\":\"2027-01-02T04:10:00Z\",\"content\":\"end\"}\n"
    );
    fs::write(&inbox, raw_inbox.as_bytes()).unwrap();

    let r_link = run_cli(&[
        "link-msg",
        "--ledger",
        led,
        "--id",
        "os-1",
        "--inbox",
        inb,
        "--since",
        "discord:u1",
        "--until",
        "u3",
        "--json",
        "--now",
        &(t0 + 30).to_string(),
    ]);
    assert_eq!(r_link.status.code(), Some(0), "{}", stderr_str(&r_link));
    let lj = parse_strict(&stdout_str(&r_link)).unwrap();
    let srcs: Vec<&str> = lj.as_object().unwrap()["src_msgs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(srcs, vec!["u1", "u2", "u3"]);

    // Idempotent repeat does not append to ledger
    let before_idem = fs::read(&ledger).unwrap();
    let r_idem = run_cli(&["link-msg", "--ledger", led, "--id", "os-1", "--src-msg", "discord:u1,u2", "--json"]);
    assert_eq!(r_idem.status.code(), Some(0));
    assert_eq!(fs::read(&ledger).unwrap(), before_idem);

    // check --inbox passes
    let r_chk = run_cli(&["check", "--ledger", led, "--inbox", inb, "--now", &(t0 + 40).to_string(), "--json"]);
    assert_eq!(r_chk.status.code(), Some(0), "{}", stdout_str(&r_chk));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_fixes_reopen_evidence_control_chars_snowflakes_and_help_flag_values() {
    use pure_tasks::ledger::{AddArgs, cmd_add};

    let root = create_canonical_temp_dir("pt-review-fixes").unwrap();
    let ledger = root.join("tasks.jsonl");
    let inbox = root.join("inbox.jsonl");
    let led = ledger.to_str().unwrap();
    let inb = inbox.to_str().unwrap();
    let t0 = 1_800_030_000u64;

    // P0-1: complete -> set --status backlog --evidence "reopen reason" must NOT emit duplicate "evidence" key
    assert_eq!(
        run_cli(&[
            "add",
            "--ledger",
            led,
            "--id",
            "reopen-1",
            "--title",
            "Reopen target",
            "--status",
            "open",
            "--repo",
            "pure",
            "--now",
            &t0.to_string(),
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&[
            "complete",
            "--ledger",
            led,
            "--id",
            "reopen-1",
            "--evidence",
            "sha:done1",
            "--now",
            &(t0 + 10).to_string(),
        ])
        .status
        .code(),
        Some(0)
    );
    let r_reopen_set = run_cli(&[
        "set",
        "--ledger",
        led,
        "--id",
        "reopen-1",
        "--status",
        "backlog",
        "--evidence",
        "reopen reason",
        "--now",
        &(t0 + 20).to_string(),
    ]);
    assert_eq!(
        r_reopen_set.status.code(),
        Some(0),
        "{}",
        stderr_str(&r_reopen_set)
    );
    // Every raw ledger line must parse strictly with zero duplicate keys
    let raw_led = fs::read_to_string(&ledger).unwrap();
    for line in raw_led.lines() {
        parse_strict(line).unwrap_or_else(|e| panic!("corrupt/dup-key line: {e}\n{line}"));
    }
    let r_chk0 = run_cli(&["check", "--ledger", led, "--now", &(t0 + 30).to_string()]);
    assert_eq!(r_chk0.status.code(), Some(0), "{}", stdout_str(&r_chk0));
    let show_reopened = parse_strict(&stdout_str(&run_cli(&[
        "show",
        "--ledger",
        led,
        "reopen-1",
        "--json",
        "--now",
        &(t0 + 30).to_string(),
    ])))
    .unwrap();
    assert_eq!(
        show_reopened.as_object().unwrap()["evidence"].as_str(),
        Some("")
    );
    // Subsequent add must succeed (ledger is healthy, not corrupted)
    assert_eq!(
        run_cli(&[
            "add",
            "--ledger",
            led,
            "--id",
            "after-reopen",
            "--title",
            "Healthy ledger",
            "--status",
            "backlog",
            "--repo",
            "pure",
            "--now",
            &(t0 + 35).to_string(),
        ])
        .status
        .code(),
        Some(0)
    );

    // P1-1: CLI add/set/accept reject control characters in OpenSpec fields without mutating ledger
    let before_ctrl = fs::read(&ledger).unwrap();
    for bad in [
        "bad\x1b[31mred",
        "osc\x1b]52;c;ZmFrZQ==\x07",
        "line1\nline2",
        "cr\rval",
        "c1\u{009b}31m",
    ] {
        assert_eq!(
            run_cli(&[
                "add", "--ledger", led, "--id", "bad-g", "--title", "T", "--status", "backlog",
                "--goal", bad,
            ])
            .status
            .code(),
            Some(2),
            "goal control char must fail: {bad:?}"
        );
        assert_eq!(
            run_cli(&[
                "set", "--ledger", led, "--id", "reopen-1", "--scope", bad,
            ])
            .status
            .code(),
            Some(2),
            "scope control char must fail: {bad:?}"
        );
        assert_eq!(
            run_cli(&[
                "accept", "--ledger", led, "--id", "reopen-1", "--add", bad,
            ])
            .status
            .code(),
            Some(2),
            "accept control char must fail: {bad:?}"
        );
    }
    // Also test embedded NUL byte directly through cmd_add (argv forbids NUL at OS layer)
    let nul_res = cmd_add(&AddArgs {
        ledger: ledger.clone(),
        id: "bad-nul".to_string(),
        title: "T".to_string(),
        src_msg: None,
        repo: "pure".to_string(),
        status: "backlog".to_string(),
        priority: "p2".to_string(),
        depends_on: None,
        why: String::new(),
        falsification: String::new(),
        note: String::new(),
        goal: Some("has\0nul".to_string()),
        scope: None,
        acceptance: Vec::new(),
        adr: None,
        event_id: String::new(),
        now: Some((t0 + 40).to_string()),
    });
    assert_eq!(nul_res.exit_code, 2);
    assert_eq!(fs::read(&ledger).unwrap(), before_ctrl);

    // P1-5: 64-bit integer Discord snowflakes (> 2^53) preserved losslessly AND 400-digit ts line not dropped
    let big_ts = "9".repeat(400);
    let inbox_content = format!(
        "{{\"id\":1456789012345678901,\"ts\":\"2027-01-02T05:00:00Z\",\"content\":\"sf1\"}}\n\
         {{\"id\":18446744073709551615,\"ts\":\"2027-01-02T05:05:00Z\",\"content\":\"sf2\"}}\n\
         {{\"id\":\"u-bigts\",\"ts\":{big_ts},\"content\":\"huge int ts\"}}\n"
    );
    fs::write(&inbox, inbox_content.as_bytes()).unwrap();

    let r_sf = run_cli(&[
        "link-msg",
        "--ledger",
        led,
        "--id",
        "reopen-1",
        "--inbox",
        inb,
        "--since",
        "1456789012345678901",
        "--until",
        "18446744073709551615",
        "--src-msg",
        "u-bigts",
        "--json",
        "--now",
        &(t0 + 50).to_string(),
    ]);
    assert_eq!(r_sf.status.code(), Some(0), "{}", stderr_str(&r_sf));
    let sf_json = parse_strict(&stdout_str(&r_sf)).unwrap();
    let sf_srcs: Vec<&str> = sf_json.as_object().unwrap()["src_msgs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        sf_srcs,
        vec!["u-bigts", "1456789012345678901", "18446744073709551615"]
    );

    let r_chk_sf = run_cli(&[
        "check",
        "--ledger",
        led,
        "--inbox",
        inb,
        "--now",
        &(t0 + 60).to_string(),
        "--json",
    ]);
    assert_eq!(r_chk_sf.status.code(), Some(0), "{}", stdout_str(&r_chk_sf));

    // P2-2: flag values "-h" and "--help" must NOT be hijacked by global help handling
    let r_hval = run_cli(&[
        "add",
        "--ledger",
        led,
        "--id",
        "help-val",
        "--title",
        "-h",
        "--note",
        "--help",
        "--status",
        "backlog",
        "--now",
        &(t0 + 70).to_string(),
    ]);
    assert_eq!(r_hval.status.code(), Some(0), "{}", stderr_str(&r_hval));
    let show_hv = parse_strict(&stdout_str(&run_cli(&[
        "show",
        "--ledger",
        led,
        "help-val",
        "--json",
        "--now",
        &(t0 + 70).to_string(),
    ])))
    .unwrap();
    assert_eq!(show_hv.as_object().unwrap()["title"].as_str(), Some("-h"));
    assert_eq!(show_hv.as_object().unwrap()["note"].as_str(), Some("--help"));

    // Actual `--help` in flag position prints usage and exits 0 without mutating ledger
    let before_help = fs::read(&ledger).unwrap();
    let r_help = run_cli(&[
        "add",
        "--ledger",
        led,
        "--id",
        "never-created",
        "--title",
        "x",
        "--help",
    ]);
    assert_eq!(r_help.status.code(), Some(0));
    assert_eq!(fs::read(&ledger).unwrap(), before_help);

    let _ = fs::remove_dir_all(&root);
}
