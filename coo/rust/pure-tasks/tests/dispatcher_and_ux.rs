//! Integration tests for `pure-task-dispatcher` (dedup, WIP=1, lease expiry, 3-pass rescan,
//! wakeup clamping + `--expand-environment=no`, fail-closed security) and refined `pure-tasks` UX
//! (`list`, `--verbose`, `tree` diamond DAG + `[CYCLES]`, `show`, `NO_COLOR`, zero-orange ANSI).

use pure_common::json::parse_strict;
use pure_tasks::dispatcher::{
    DispatchConfig, DispatchHooks, WAKEUP_MAX_S, WAKEUP_MIN_S, dispatch, is_safe_unit_name,
};
use pure_tasks::ledger::{ListArgs, ShowArgs, cmd_list, cmd_show};
use pure_tasks::storage::{FileStatKey, create_canonical_temp_dir};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

fn tasks_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pure-tasks")
}

fn disp_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pure-task-dispatcher")
}

fn run_disp(args: &[&str]) -> Output {
    Command::new(disp_bin())
        .args(args)
        .output()
        .expect("spawn pure-task-dispatcher")
}

fn run_tasks(args: &[&str]) -> Output {
    Command::new(tasks_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("spawn pure-tasks")
}

#[test]
fn dispatcher_ready_dedup_rearm_lease_expiry_and_fail_closed() {
    let root = create_canonical_temp_dir("pt-disp").unwrap();
    let ledger = root.join("share").join("tasks.jsonl");
    let events = root.join("state").join("chief-events.jsonl");
    let state = root.join("state").join("task-dispatcher-state.json");
    let t0 = 1_800_000_000u64;

    // 1. Missing ledger -> 0 emitted, no files created
    let r0 = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--json",
    ]);
    assert!(r0.status.success());
    assert!(!events.exists());
    assert!(!state.exists());

    // 2. Seed ledger with priority/tie-break, WIP-locked repo, and leased open task
    fs::create_dir_all(ledger.parent().unwrap()).unwrap();
    let fake_sk = ["sk", "-", "AAAAAAAAAAAAAAAAAAAAAAAA"].concat();
    let v1 = format!(
        "{{\"op\":\"add\",\"id\":\"t-newer\",\"title\":\"Later\",\"status\":\"backlog\",\"repo\":\"Pure\",\"ts\":\"2026-12-29T12:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"t-b\",\"title\":\"Tie B\",\"status\":\"backlog\",\"repo\":\"pure\",\"ts\":\"2026-12-29T10:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"t-a\",\"title\":\"Tie A {fake_sk}\",\"status\":\"backlog\",\"repo\":\"PURE\",\"ts\":\"2026-12-29T10:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"o-lease\",\"title\":\"Leased\",\"status\":\"open\",\"repo\":\"busy\",\"owner\":\"w1\",\"lease_until\":{},\"ts\":\"2026-12-29T08:00:00Z\"}}\n\
         {{\"op\":\"add\",\"id\":\"q-busy\",\"title\":\"Queued\",\"status\":\"backlog\",\"repo\":\"busy\",\"ts\":\"2026-12-29T09:00:00Z\"}}\n",
        t0 + 100
    );
    fs::write(&ledger, &v1).unwrap();

    // 3. Dry-run emits nothing on disk
    let r_dry = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--now",
        &t0.to_string(),
        "--dry-run",
        "--json",
    ]);
    assert!(r_dry.status.success());
    let j_dry = parse_strict(&String::from_utf8(r_dry.stdout).unwrap()).unwrap();
    assert_eq!(j_dry.as_object().unwrap()["emitted_count"].as_u64_exact(), Some(1));
    assert_eq!(j_dry.as_object().unwrap()["wakeup_delay_s"].as_u64_exact(), Some(100));
    assert!(!events.exists());
    assert!(!state.exists());

    // 4. Live emit picks t-a, redacts secret, writes 0600 events + state
    let r1 = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--now",
        &t0.to_string(),
        "--json",
    ]);
    assert!(r1.status.success());
    let ev_raw = fs::read_to_string(&events).unwrap();
    assert!(!ev_raw.contains(&fake_sk));
    assert!(ev_raw.contains("\"task_id\":\"t-a\""));
    assert!(ev_raw.contains("\"repo\":\"pure\""));
    assert!(ev_raw.contains("\"backlog_count\":3"));
    #[cfg(unix)]
    {
        assert_eq!(fs::metadata(&events).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // 5. Dedup on unchanged ledger
    let r2 = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--now",
        &(t0 + 10).to_string(),
        "--json",
    ]);
    assert!(r2.status.success());
    assert_eq!(
        parse_strict(&String::from_utf8(r2.stdout).unwrap()).unwrap().as_object().unwrap()["emitted_count"].as_u64_exact(),
        Some(0)
    );

    // 6. At t0+100 lease expires -> emits deduped TASK_LEASE_EXPIRED
    let r_exp = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--now",
        &(t0 + 100).to_string(),
        "--json",
    ]);
    assert!(r_exp.status.success());
    let exp_raw = fs::read_to_string(&events).unwrap();
    assert!(exp_raw.contains("\"event\":\"TASK_LEASE_EXPIRED\""));
    assert!(exp_raw.contains("\"task_id\":\"o-lease\""));
    let lines_before = exp_raw.lines().count();

    // Repeat at t0+110 -> lease expiry deduped!
    let r_exp2 = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--now",
        &(t0 + 110).to_string(),
    ]);
    assert!(r_exp2.status.success());
    assert_eq!(fs::read_to_string(&events).unwrap().lines().count(), lines_before);

    // 7. Corrupt state JSON & unsafe wakeup_unit fail closed (rc=1)
    assert!(!is_safe_unit_name("-foo.service"));
    assert!(is_safe_unit_name("pure-task-wakeup-123-abcd1234"));
    fs::write(&state, "{\"version\":1,\"last_emitted\":{},\"wakeup_unit\":\"-bad.service\"}\n").unwrap();
    let r_bad_st = run_disp(&[
        "--ledger",
        ledger.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
    ]);
    assert_eq!(r_bad_st.status.code(), Some(1));

    // 8. Symlink & FIFO ledger fail closed without blocking
    #[cfg(unix)]
    {
        let sym = root.join("sym.jsonl");
        symlink(&ledger, &sym).unwrap();
        assert_eq!(
            run_disp(&[
                "--ledger",
                sym.to_str().unwrap(),
                "--events",
                events.to_str().unwrap(),
                "--state",
                root.join("s2.json").to_str().unwrap(),
            ]).status.code(),
            Some(1)
        );
        let fifo = root.join("fifo.jsonl");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert_eq!(
            run_disp(&[
                "--ledger",
                fifo.to_str().unwrap(),
                "--events",
                events.to_str().unwrap(),
                "--state",
                root.join("s3.json").to_str().unwrap(),
            ]).status.code(),
            Some(1)
        );
        // FIFO state.json and events.jsonl must also fail closed without blocking (W4 FIFO parity)
        let fifo_state = root.join("fifo-state.json");
        let fifo_events = root.join("fifo-events.jsonl");
        let s4 = root.join("s4.json");
        let t0_s = t0.to_string();
        assert!(Command::new("mkfifo").arg(&fifo_state).status().unwrap().success());
        assert!(Command::new("mkfifo").arg(&fifo_events).status().unwrap().success());
        let r_fifo_st = run_disp(&[
            "--ledger",
            ledger.to_str().unwrap(),
            "--events",
            events.to_str().unwrap(),
            "--state",
            fifo_state.to_str().unwrap(),
            "--now",
            &t0_s,
        ]);
        assert_eq!(r_fifo_st.status.code(), Some(1));
        let st_err = String::from_utf8_lossy(&r_fifo_st.stderr);
        assert!(
            st_err.contains("non-regular") && st_err.contains("state"),
            "expected non-regular state FIFO error, got: {st_err}"
        );

        let r_fifo_ev = run_disp(&[
            "--ledger",
            ledger.to_str().unwrap(),
            "--events",
            fifo_events.to_str().unwrap(),
            "--state",
            s4.to_str().unwrap(),
            "--now",
            &t0_s,
        ]);
        assert_eq!(r_fifo_ev.status.code(), Some(1));
        let ev_err = String::from_utf8_lossy(&r_fifo_ev.stderr);
        assert!(
            ev_err.contains("non-regular") && ev_err.contains("events"),
            "expected non-regular events FIFO error, got: {ev_err}"
        );
        assert!(
            !root.join("fifo-events.jsonl.lock").exists(),
            "FIFO events target must fail before creating lockfile"
        );
        assert!(
            !s4.exists(),
            "FIFO events failure must not advance/write state file s4.json"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dispatcher_3pass_rescan_and_wakeup_clamping_expand_env_no_and_disarm() {
    let root = create_canonical_temp_dir("pt-disp-hooks").unwrap();
    let ledger = root.join("tasks.jsonl");
    let events = root.join("events.jsonl");
    let state = root.join("state.json");
    let t0 = 1_800_000_000u64;

    // Task with future retry_after beyond WAKEUP_MAX_S (clamped to 86400s)
    fs::write(
        &ledger,
        format!(
            "{{\"op\":\"add\",\"id\":\"t-wait\",\"title\":\"Wait\",\"status\":\"backlog\",\"repo\":\"r1\",\"retry_after\":{},\"ts\":\"2026-12-29T10:00:00Z\"}}\n",
            t0 + 200_000
        ),
    ).unwrap();

    // 1. Bounded 3-pass rescan truncation + wakeup command inspection
    let mut tick = 0i64;
    let mut stat_probe = |_p: &std::path::Path| -> Result<Option<FileStatKey>, String> {
        tick += 1;
        Ok(Some(FileStatKey {
            mtime_sec: tick,
            mtime_nsec: 0,
            size: 100,
            ino: 1,
        }))
    };
    let mut armed_cmds: Vec<Vec<String>> = Vec::new();
    let mut disarmed_timers: Vec<String> = Vec::new();
    let cfg = DispatchConfig {
        ledger_path: ledger.clone(),
        events_path: events.clone(),
        state_path: state.clone(),
        dry_run: false,
        now_epoch: Some(t0),
        arm_wakeup: true,
    };
    let sum = {
        let mut runner = |cmd: &[String]| -> bool {
            armed_cmds.push(cmd.to_vec());
            true
        };
        let mut disarmer = |timer: &str| -> bool {
            disarmed_timers.push(timer.to_string());
            true
        };
        let mut hooks = DispatchHooks {
            stat_fn: Some(&mut stat_probe),
            wakeup_runner: Some(&mut runner),
            wakeup_disarmer: Some(&mut disarmer),
            self_exe: Some(PathBuf::from("/usr/local/bin/pure-task-dispatcher")),
        };
        dispatch(&cfg, &mut hooks).unwrap()
    };
    assert_eq!(sum.passes, 3);
    assert!(sum.rescan_truncated);
    assert_eq!(sum.wakeup_delay_s, Some(WAKEUP_MAX_S));
    assert!(sum.wakeup_armed);
    assert_eq!(armed_cmds.len(), 1);
    assert!(armed_cmds[0].contains(&"--expand-environment=no".to_string()));
    assert!(armed_cmds[0].contains(&format!("--on-active={WAKEUP_MAX_S}s")));

    // 2. When ledger becomes idle (no future retry/lease), previous custom timer is disarmed!
    fs::write(
        &ledger,
        "{\"op\":\"add\",\"id\":\"t-done\",\"title\":\"Done\",\"status\":\"open\",\"repo\":\"r1\",\"ts\":\"2026-12-29T10:00:00Z\"}\n\
         {\"op\":\"set\",\"id\":\"t-done\",\"status\":\"done\",\"evidence\":\"ok\",\"ts\":\"2026-12-29T11:00:00Z\"}\n",
    ).unwrap();
    let sum2 = {
        let mut runner2 = |cmd: &[String]| -> bool {
            armed_cmds.push(cmd.to_vec());
            true
        };
        let mut disarmer2 = |timer: &str| -> bool {
            disarmed_timers.push(timer.to_string());
            true
        };
        let mut hooks2 = DispatchHooks {
            stat_fn: None,
            wakeup_runner: Some(&mut runner2),
            wakeup_disarmer: Some(&mut disarmer2),
            self_exe: Some(PathBuf::from("/usr/local/bin/pure-task-dispatcher")),
        };
        dispatch(&cfg, &mut hooks2).unwrap()
    };
    assert!(!sum2.wakeup_armed);
    assert!(sum2.wakeup_disarmed);
    assert!(!disarmed_timers.is_empty());
    assert!(disarmed_timers.last().unwrap().starts_with("pure-task-wakeup-"));

    // 3. Lower bound clamping WAKEUP_MIN_S = 1s
    fs::write(
        &ledger,
        format!(
            "{{\"op\":\"add\",\"id\":\"t-soon\",\"title\":\"Soon\",\"status\":\"backlog\",\"repo\":\"r1\",\"retry_after\":{},\"ts\":\"2026-12-29T10:00:00Z\"}}\n",
            t0 + 1
        ),
    ).unwrap();
    let mut cfg_dry = cfg.clone();
    cfg_dry.dry_run = true;
    let sum3 = dispatch(&cfg_dry, &mut DispatchHooks::default()).unwrap();
    assert_eq!(sum3.wakeup_delay_s, Some(WAKEUP_MIN_S));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn refined_ux_list_verbose_tree_diamond_cycles_show_and_color_rules() {
    let root = create_canonical_temp_dir("pt-ux").unwrap();
    let ledger = root.join("tasks.jsonl");
    let led = ledger.to_str().unwrap();
    let t0 = 1_800_000_000u64;

    // 26 source message IDs -> default `list` MUST hide raw wall and show `srcs:26`
    let twenty_six = (1..=26).map(|i| format!("15888700000000000{i:02}")).collect::<Vec<_>>().join(",");
    assert_eq!(
        run_tasks(&[
            "add",
            "--ledger",
            led,
            "--id",
            "root-a",
            "--title",
            "Foundation A",
            "--repo",
            "pure",
            "--status",
            "open",
            "--priority",
            "p1",
            "--src-msg",
            &twenty_six,
            "--goal",
            "Ship zero-dep Rust CLI",
            "--scope",
            "pure-tasks",
            "--accept",
            "Unit tests pass",
            "--accept",
            "Clippy clean",
            "--accept",
            "Hygiene green",
            "--adr",
            "ADR-0001",
            "--now",
            &t0.to_string(),
        ]).status.code(),
        Some(0)
    );
    assert_eq!(
        run_tasks(&["accept", "--ledger", led, "--id", "root-a", "--done", "1", "--now", &(t0 + 1).to_string()]).status.code(),
        Some(0)
    );

    // Diamond DAG: root-a -> branch-b & branch-c -> join-d
    assert_eq!(
        run_tasks(&[
            "add", "--ledger", led, "--id", "branch-b", "--title", "Branch B",
            "--repo", "pure", "--status", "backlog", "--blocked-by", "root-a", "--now", &(t0 + 2).to_string()
        ]).status.code(),
        Some(0)
    );
    assert_eq!(
        run_tasks(&[
            "add", "--ledger", led, "--id", "branch-c", "--title", "Branch C",
            "--repo", "pure", "--status", "backlog", "--blocked-by", "root-a", "--now", &(t0 + 3).to_string()
        ]).status.code(),
        Some(0)
    );
    assert_eq!(
        run_tasks(&[
            "add", "--ledger", led, "--id", "join-d", "--title", "Diamond Join D",
            "--repo", "pure", "--status", "backlog", "--blocked-by", "branch-b,branch-c", "--now", &(t0 + 4).to_string()
        ]).status.code(),
        Some(0)
    );
    // Independent backlog task in wip-locked repo & retry-waiting task in other repo
    assert_eq!(
        run_tasks(&[
            "add", "--ledger", led, "--id", "queued-e", "--title", "Queued in busy repo",
            "--repo", "pure", "--status", "backlog", "--now", &(t0 + 5).to_string()
        ]).status.code(),
        Some(0)
    );
    // Append a 2-node cycle directly to verify `[CYCLES]` group renders without looping
    let mut raw = fs::read_to_string(&ledger).unwrap();
    raw.push_str("{\"op\":\"add\",\"id\":\"cyc-1\",\"title\":\"Cycle 1\",\"status\":\"backlog\",\"repo\":\"cyc\",\"depends_on\":[\"cyc-2\"],\"ts\":\"2027-01-15T08:00:00Z\"}\n");
    raw.push_str("{\"op\":\"add\",\"id\":\"cyc-2\",\"title\":\"Cycle 2\",\"status\":\"backlog\",\"repo\":\"cyc\",\"depends_on\":[\"cyc-1\"],\"ts\":\"2027-01-15T08:00:01Z\"}\n");
    raw.push_str(&format!("{{\"op\":\"add\",\"id\":\"retry-f\",\"title\":\"Backoff wait\",\"status\":\"backlog\",\"repo\":\"other\",\"retry_after\":{},\"ts\":\"2027-01-15T08:00:02Z\"}}\n", t0 + 240));
    fs::write(&ledger, raw).unwrap();

    // 1. Default `list` hides 26-ID `src=` wall, shows `srcs:26`, `[1/3]`, `ADR-0001`, zero ANSI with NO_COLOR=1
    let r_list = run_tasks(&["list", "--ledger", led, "--now", &(t0 + 10).to_string()]);
    assert_eq!(r_list.status.code(), Some(0));
    let list_out = String::from_utf8(r_list.stdout).unwrap();
    assert!(!list_out.contains("\x1b["), "NO_COLOR=1 must emit zero ANSI");
    assert!(!list_out.contains("1588870000000000001"), "default list must hide raw 26-ID wall:\n{list_out}");
    assert!(list_out.contains("srcs:26"), "{list_out}");
    assert!(list_out.contains("[1/3]"), "{list_out}");
    assert!(list_out.contains("ADR-0001"), "{list_out}");
    assert!(list_out.contains("deps:2/2"), "{list_out}");
    assert!(list_out.contains("TOTAL 8 (open=1 review=0 backlog=7 blocked_owner=0)"), "{list_out}");

    // 2. `--verbose` reveals full IDs and OpenSpec fields
    let r_verb = run_tasks(&["list", "--ledger", led, "--verbose", "--now", &(t0 + 10).to_string()]);
    let verb_out = String::from_utf8(r_verb.stdout).unwrap();
    assert!(verb_out.contains("1588870000000000001"));
    assert!(verb_out.contains("1588870000000000026"));
    assert!(verb_out.contains("goal: Ship zero-dep Rust CLI"));
    assert!(verb_out.contains("scope: pure-tasks"));
    assert!(verb_out.contains("1. [x] Unit tests pass"));

    // 3. `tree` renders multi-level chains, diamond `(ref)`, derived badges, and `[CYCLES]` without looping!
    let r_tree = run_tasks(&["tree", "--ledger", led, "--now", &(t0 + 10).to_string()]);
    assert_eq!(r_tree.status.code(), Some(0));
    let tree_out = String::from_utf8(r_tree.stdout).unwrap();
    assert!(tree_out.contains("├─ branch-b [backlog:blocked_dep]"), "{tree_out}");
    assert!(tree_out.contains("└─ branch-c [backlog:blocked_dep]"), "{tree_out}");
    assert!(tree_out.contains("join-d [backlog:blocked_dep]"), "{tree_out}");
    assert!(tree_out.contains("(ref)"), "diamond DAG must mark shared ref:\n{tree_out}");
    assert!(tree_out.contains("queued-e [backlog:wip_locked]"), "{tree_out}");
    assert!(tree_out.contains("retry-f [backlog:retry 4m]"), "{tree_out}");
    assert!(tree_out.contains("[CYCLES]"), "{tree_out}");
    assert!(tree_out.contains("cyc-1 [backlog:blocked_cycle]"), "{tree_out}");
    assert!(tree_out.contains("cyc-2 [backlog:blocked_cycle]"), "{tree_out}");

    // 4. `show` displays depends_on + reverse blocks + acceptance + OpenSpec
    let r_show = run_tasks(&["show", "--ledger", led, "root-a", "--now", &(t0 + 10).to_string()]);
    assert_eq!(r_show.status.code(), Some(0));
    let show_out = String::from_utf8(r_show.stdout).unwrap();
    assert!(show_out.contains("TASK           root-a"), "{show_out}");
    assert!(show_out.contains("blocks:      branch-b (backlog), branch-c (backlog)"), "{show_out}");
    assert!(show_out.contains("ACCEPT         [1/3]"), "{show_out}");
    assert!(show_out.contains("1. [x] Unit tests pass"), "{show_out}");

    let r_show_j = run_tasks(&["show", "--ledger", led, "--id", "root-a", "--json", "--now", &(t0 + 10).to_string()]);
    let sj = parse_strict(&String::from_utf8(r_show_j.stdout).unwrap()).unwrap();
    let blocks: Vec<&str> = sj.as_object().unwrap()["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(blocks, vec!["branch-b", "branch-c"]);

    // 5. TTY color mode emits Catppuccin Mocha ANSI with ZERO `#fab387` (`250;179;135`) orange!
    let colored_list = cmd_list(&ListArgs {
        ledger: ledger.clone(),
        show_all: false,
        repo: None,
        status: None,
        tree: false,
        verbose: false,
        json: false,
        now: Some((t0 + 10).to_string()),
        force_color: Some(true),
    });
    assert!(colored_list.stdout.contains("\x1b[38;2;"));
    assert!(!colored_list.stdout.contains("250;179;135"), "zero orange allowed!");

    let colored_show = cmd_show(&ShowArgs {
        ledger: ledger.clone(),
        id: "root-a".to_string(),
        json: false,
        now: Some((t0 + 10).to_string()),
        force_color: Some(true),
    });
    assert!(colored_show.stdout.contains("\x1b[38;2;"));
    assert!(!colored_show.stdout.contains("250;179;135"), "zero orange allowed!");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_fixes_terminal_escape_sanitization_cjk_alignment_and_dispatcher_abspath() {
    use pure_tasks::dispatcher::{
        DEFAULT_WAKEUP_UNIT, build_wakeup_cmd, default_events_path, default_state_path,
        lexical_abspath,
    };
    use pure_tasks::format::display_width;
    use pure_tasks::ledger::default_ledger_path;
    use std::path::Path;

    let root = create_canonical_temp_dir("pt-ux-fixes").unwrap();
    let ledger = root.join("tasks.jsonl");
    let led = ledger.to_str().unwrap();
    let t0 = 1_800_040_000u64;

    // P1-1: Seed legacy ledger containing CSI, OSC (BEL & ST), 8-bit CSI 0x9B, CR/LF row forgery
    // (including hostile OSC-52 / CRLF `ts` values rendered in `show` TIMESTAMPS).
    let hostile_lines = concat!(
        "{\"op\":\"add\",\"id\":\"hostile-1\",\"title\":\"Hi\\u001b[31mRED\\u001b[0m\\u001b]52;c;ZmFrZQ==\\u0007\\u009b31m\\r\\nFORGED_ROW\",\"status\":\"open\",\"repo\":\"r\\u001b[32me\\u0007po\",\"priority\":\"p1\",\"why\":\"w\\u001b[1mhy\\nLINE2\",\"note\":\"n\\u0007ote\",\"owner\":\"op\\u001b[33mer\",\"lease_until\":1800030000,\"rejected\":[\"bad\\u001b[31mrej\"],\"ts\":\"2027-01-01T00:00:00Z\\u001b]52;c;ZmFrZQ==\\u0007\\r\\nTS_SPOOF_CREATED\"}\n",
        "{\"op\":\"set\",\"id\":\"hostile-1\",\"note\":\"upd\",\"ts\":\"2027-01-01T01:00:00Z\\u001b]52;c;ZmFrZQ==\\u0007\\r\\nTS_SPOOF_UPDATED\"}\n",
        "{\"op\":\"add\",\"id\":\"hostile-2\",\"title\":\"Next\\u001b]0;pwned\\u001b\\\\\\r\\nSPOOF\",\"status\":\"backlog\",\"repo\":\"clean\",\"priority\":\"p0\",\"ts\":\"2027-01-02T00:00:00Z\"}\n"
    );
    fs::write(&ledger, hostile_lines.as_bytes()).unwrap();

    for cmd_args in [
        vec!["list", "--ledger", led, "--now", "1800040000"],
        vec!["list", "--ledger", led, "--verbose", "--now", "1800040000"],
        vec!["tree", "--ledger", led, "--now", "1800040000"],
        vec!["show", "--ledger", led, "hostile-1", "--now", "1800040000"],
        vec!["next", "--ledger", led, "--now", "1800040000"],
        vec!["check", "--ledger", led, "--now", "1800040000"],
    ] {
        let out = run_tasks(&cmd_args);
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains('\x1b'), "ESC leaked in {cmd_args:?}:\n{stdout}");
        assert!(!stdout.contains('\x07'), "BEL leaked in {cmd_args:?}:\n{stdout}");
        assert!(!stdout.contains('\u{009b}'), "8-bit CSI leaked in {cmd_args:?}:\n{stdout}");
        assert!(!stdout.contains('\r'), "CR leaked in {cmd_args:?}:\n{stdout}");
        for ch in stdout.chars() {
            if ch != '\n' {
                let u = ch as u32;
                assert!(
                    u > 0x1F && !(0x7F..=0x9F).contains(&u),
                    "control char U+{u:04X} leaked in {cmd_args:?}:\n{stdout}"
                );
            }
        }
        for line in stdout.lines() {
            assert!(
                !line.trim_start().starts_with("FORGED_ROW")
                    && !line.trim_start().starts_with("SPOOF")
                    && !line.trim_start().starts_with("TS_SPOOF_CREATED")
                    && !line.trim_start().starts_with("TS_SPOOF_UPDATED"),
                "row forgery succeeded in {cmd_args:?}:\n{stdout}"
            );
        }
    }

    // P2-1: CJK repo names + 50-char task IDs maintain identical display column alignment for TITLE
    let align_ledger = root.join("align.jsonl");
    let aled = align_ledger.to_str().unwrap();
    let long_id = "long-task-id-0123456789-abcdefghijklmnopqrstuvwxyz";
    assert_eq!(long_id.len(), 50);
    for (id, repo, title) in [
        ("t1", "pure", "TITLE_MARKER_A"),
        (long_id, "台灣代理", "TITLE_MARKER_B"),
        ("t3", "台灣代理伺服器非常長的名稱超過十八欄", "TITLE_MARKER_C"),
    ] {
        assert_eq!(
            run_tasks(&[
                "add",
                "--ledger",
                aled,
                "--id",
                id,
                "--title",
                title,
                "--repo",
                repo,
                "--status",
                "backlog",
                "--now",
                &t0.to_string(),
            ])
            .status
            .code(),
            Some(0)
        );
    }
    let list_out = String::from_utf8(
        run_tasks(&["list", "--ledger", aled, "--now", &(t0 + 60).to_string()]).stdout,
    )
    .unwrap();
    let lines: Vec<&str> = list_out.lines().collect();
    let hdr_col = display_width(lines[0].split("TITLE").next().unwrap());
    let mut matched_rows = 0;
    for marker in ["TITLE_MARKER_A", "TITLE_MARKER_B", "TITLE_MARKER_C"] {
        let row = lines
            .iter()
            .find(|l| l.contains(marker))
            .unwrap_or_else(|| panic!("missing {marker} in:\n{list_out}"));
        let col = display_width(row.split(marker).next().unwrap());
        assert_eq!(
            col, hdr_col,
            "column drift for {marker}: expected {hdr_col}, got {col}\n{list_out}"
        );
        matched_rows += 1;
    }
    assert_eq!(matched_rows, 3);

    // P2-7: lexical_abspath normalizes `.` and `..`, so default paths with `/./` match is_default_paths
    assert_eq!(
        lexical_abspath(Path::new("/a/./b/../c/./tasks.jsonl")),
        PathBuf::from("/a/c/tasks.jsonl")
    );
    assert_eq!(lexical_abspath(Path::new("/../root.jsonl")), PathBuf::from("/root.jsonl"));

    let def_led = default_ledger_path();
    let def_ev = default_events_path();
    let def_st = default_state_path();
    let dot_led = def_led.parent().unwrap().join(".").join(def_led.file_name().unwrap());
    let dotdot_ev = def_ev
        .parent()
        .unwrap()
        .join("sub")
        .join("..")
        .join(def_ev.file_name().unwrap());
    let cmd = build_wakeup_cmd(60, &dot_led, &dotdot_ev, &def_st, None, None);
    assert!(
        cmd.contains(&format!("--unit={DEFAULT_WAKEUP_UNIT}")),
        "normalized default paths must select default wakeup unit: {cmd:?}"
    );
    assert!(
        !cmd.contains(&"--expand-environment=no".to_string()),
        "default wakeup unit must not use custom runner args: {cmd:?}"
    );

    let _ = fs::remove_dir_all(&root);
}
