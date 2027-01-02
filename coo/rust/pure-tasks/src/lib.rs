//! Zero-dependency Rust task commitment ledger CLI (`pure-tasks`) and event-driven
//! dispatcher (`pure-task-dispatcher`) sharing `pure-fsm` directly.

pub mod dispatcher;
pub mod format;
pub mod ledger;
pub mod storage;

use crate::ledger::{
    AcceptArgs, AddArgs, CheckArgs, ClaimArgs, LinkMsgArgs, ListArgs, MirrorArgs, NextArgs,
    PlanWavesArgs, ReasonEventArgs, SetArgs, ShowArgs, SimpleEventArgs, TargetEventArgs,
    TerminalEventArgs, cmd_accept, cmd_add, cmd_block_owner, cmd_check, cmd_claim, cmd_expire_lease,
    cmd_link_msg, cmd_list, cmd_mirror, cmd_next, cmd_plan_waves, cmd_promote, cmd_reject,
    cmd_reopen, cmd_set, cmd_show, cmd_submit_review, cmd_terminal_event, cmd_unblock,
};
use crate::storage::create_canonical_temp_dir;
use pure_fsm::task_fsm::{TaskEvent, TaskState};
use std::fs;

/// Built-in end-to-end selftest for `pure-tasks --selftest` (canonicalized temp dir safe on macOS).
pub fn run_tasks_selftest() -> Result<(), String> {
    let root = create_canonical_temp_dir("pure-tasks-selftest")?;
    let res = (|| -> Result<(), String> {
        let ledger = root.join("tasks.jsonl");
        let mirror_dst = root.join("mirror.jsonl");
        let t0 = "1800000000";

        // 1. Add with OpenSpec fields + secret redaction
        let fake_sk = ["sk", "-", "SELFTEST_SECRET_0123456789"].concat();
        let r_add = cmd_add(&AddArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            title: format!("Foundation task {fake_sk}"),
            src_msg: Some(vec!["discord:1001,1002".to_string()]),
            repo: "pure".to_string(),
            status: "backlog".to_string(),
            priority: "p1".to_string(),
            depends_on: None,
            why: "core wave".to_string(),
            falsification: "fails tests".to_string(),
            note: String::new(),
            goal: Some("Build solid foundation".to_string()),
            scope: Some("pure-tasks".to_string()),
            acceptance: vec!["Clippy zero warnings".to_string(), "All tests green".to_string()],
            adr: Some("ADR-0001".to_string()),
            event_id: "st-1".to_string(),
            now: Some(t0.to_string()),
        });
        if r_add.exit_code != 0 {
            return Err(format!("selftest add failed: {}", r_add.stderr));
        }

        // 2. Acceptance toggle + append
        let r_acc = cmd_accept(&AcceptArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            done: vec!["1".to_string()],
            undone: Vec::new(),
            add: vec!["Zero leaks".to_string()],
            note: String::new(),
            event_id: "st-acc".to_string(),
            now: Some("1800000005".to_string()),
            json: true,
        });
        if r_acc.exit_code != 0 || !r_acc.stdout.contains("\"done\":1,\"total\":3") {
            return Err(format!("selftest accept failed: {} {}", r_acc.stdout, r_acc.stderr));
        }

        // 3. Dependent task + list / tree / show / next
        let r_add_b = cmd_add(&AddArgs {
            ledger: ledger.clone(),
            id: "t-b".to_string(),
            title: "Follow-up task".to_string(),
            src_msg: None,
            repo: "pure".to_string(),
            status: "backlog".to_string(),
            priority: "p2".to_string(),
            depends_on: Some(vec!["t-a".to_string()]),
            why: String::new(),
            falsification: String::new(),
            note: String::new(),
            goal: None,
            scope: None,
            acceptance: Vec::new(),
            adr: None,
            event_id: String::new(),
            now: Some("1800000010".to_string()),
        });
        if r_add_b.exit_code != 0 {
            return Err(format!("selftest add t-b failed: {}", r_add_b.stderr));
        }

        let r_list = cmd_list(&ListArgs {
            ledger: ledger.clone(),
            show_all: false,
            repo: None,
            status: None,
            tree: false,
            verbose: false,
            json: false,
            now: Some("1800000020".to_string()),
            force_color: Some(false),
        });
        if r_list.exit_code != 0
            || !r_list.stdout.contains("[1/3]")
            || !r_list.stdout.contains("ADR-0001")
            || !r_list.stdout.contains("srcs:2")
            || r_list.stdout.contains("src=1001,1002")
        {
            return Err(format!("selftest list UX mismatch:\n{}", r_list.stdout));
        }

        let r_tree = cmd_list(&ListArgs {
            ledger: ledger.clone(),
            show_all: false,
            repo: None,
            status: None,
            tree: true,
            verbose: false,
            json: false,
            now: Some("1800000020".to_string()),
            force_color: Some(false),
        });
        if r_tree.exit_code != 0 || !r_tree.stdout.contains("└─ t-b") {
            return Err(format!("selftest tree mismatch:\n{}", r_tree.stdout));
        }

        let r_show = cmd_show(&ShowArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            json: false,
            now: Some("1800000020".to_string()),
            force_color: Some(false),
        });
        if r_show.exit_code != 0 || !r_show.stdout.contains("blocks:") || !r_show.stdout.contains("t-b") {
            return Err(format!("selftest show mismatch:\n{}", r_show.stdout));
        }

        // 4. Full lifecycle: claim -> submit-review -> reject -> promote -> submit-review -> approve -> reopen -> drop
        let r_claim = cmd_claim(&ClaimArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            owner: "worker-1".to_string(),
            ttl: 300,
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000030".to_string()),
        });
        if r_claim.exit_code != 0 {
            return Err(format!("selftest claim failed: {}", r_claim.stderr));
        }
        let r_rev = cmd_submit_review(&SimpleEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000040".to_string()),
        });
        if r_rev.exit_code != 0 {
            return Err(format!("selftest submit-review failed: {}", r_rev.stderr));
        }
        let r_rej = cmd_reject(&ReasonEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            reason: "needs polish".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000050".to_string()),
        });
        if r_rej.exit_code != 0 {
            return Err(format!("selftest reject failed: {}", r_rej.stderr));
        }
        let r_blk = cmd_block_owner(&ReasonEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            reason: "owner signoff".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000060".to_string()),
        });
        if r_blk.exit_code != 0 {
            return Err(format!("selftest block-owner failed: {}", r_blk.stderr));
        }
        let r_unblk = cmd_unblock(&TargetEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            to: "backlog".to_string(),
            reason: String::new(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000070".to_string()),
        });
        if r_unblk.exit_code != 0 {
            return Err(format!("selftest unblock failed: {}", r_unblk.stderr));
        }
        let r_pro = cmd_promote(&SimpleEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000080".to_string()),
        });
        if r_pro.exit_code != 0 {
            return Err(format!("selftest promote failed: {}", r_pro.stderr));
        }
        let r_rev2 = cmd_submit_review(&SimpleEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000090".to_string()),
        });
        if r_rev2.exit_code != 0 {
            return Err(format!("selftest submit-review2 failed: {}", r_rev2.stderr));
        }
        let r_app = cmd_terminal_event(
            &TerminalEventArgs {
                ledger: ledger.clone(),
                id: "t-a".to_string(),
                evidence: "sha:selftest1".to_string(),
                note: String::new(),
                event_id: String::new(),
                now: Some("1800000100".to_string()),
            },
            TaskEvent::Approve,
            TaskState::Done,
            "APPROVED",
        );
        if r_app.exit_code != 0 {
            return Err(format!("selftest approve failed: {}", r_app.stderr));
        }
        // Now t-b is ready via next
        let r_next = cmd_next(&NextArgs {
            ledger: ledger.clone(),
            repo: "pure".to_string(),
            now: Some("1800000110".to_string()),
            json: false,
        });
        if r_next.exit_code != 0 || !r_next.stdout.starts_with("NEXT t-b ") {
            return Err(format!("selftest next mismatch: {}", r_next.stdout));
        }

        // 5. link-msg, set, reopen, expire-lease, plan-waves, check, mirror
        let r_link = cmd_link_msg(&LinkMsgArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            src_msg: Some(vec!["1003".to_string()]),
            since: String::new(),
            until: String::new(),
            inbox: String::new(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000120".to_string()),
            json: false,
        });
        if r_link.exit_code != 0 {
            return Err(format!("selftest link-msg failed: {}", r_link.stderr));
        }
        let r_set = cmd_set(&SetArgs {
            ledger: ledger.clone(),
            id: "t-b".to_string(),
            status: Some("open".to_string()),
            src_msg: None,
            evidence: String::new(),
            note: "starting".to_string(),
            priority: None,
            depends_on: None,
            why: None,
            falsification: None,
            goal: Some("Finish B".to_string()),
            scope: None,
            acceptance_add: Vec::new(),
            accept_done: Vec::new(),
            accept_undone: Vec::new(),
            adr: None,
            event_id: String::new(),
            now: Some("1800000130".to_string()),
        });
        if r_set.exit_code != 0 {
            return Err(format!("selftest set failed: {}", r_set.stderr));
        }
        let r_claim_b = cmd_claim(&ClaimArgs {
            ledger: ledger.clone(),
            id: "t-b".to_string(),
            owner: "w2".to_string(),
            ttl: 60,
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000140".to_string()),
        });
        if r_claim_b.exit_code != 0 {
            return Err(format!("selftest claim b failed: {}", r_claim_b.stderr));
        }
        let r_exp = cmd_expire_lease(&SimpleEventArgs {
            ledger: ledger.clone(),
            id: "t-b".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000200".to_string()),
        });
        if r_exp.exit_code != 0 {
            return Err(format!("selftest expire-lease failed: {}", r_exp.stderr));
        }
        let r_reopen = cmd_reopen(&TargetEventArgs {
            ledger: ledger.clone(),
            id: "t-a".to_string(),
            to: "backlog".to_string(),
            reason: "recheck".to_string(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000210".to_string()),
        });
        if r_reopen.exit_code != 0 {
            return Err(format!("selftest reopen failed: {}", r_reopen.stderr));
        }
        let r_drop = cmd_terminal_event(
            &TerminalEventArgs {
                ledger: ledger.clone(),
                id: "t-a".to_string(),
                evidence: "superseded:selftest".to_string(),
                note: String::new(),
                event_id: String::new(),
                now: Some("1800000220".to_string()),
            },
            TaskEvent::Drop,
            TaskState::Dropped,
            "DROPPED",
        );
        if r_drop.exit_code != 0 {
            return Err(format!("selftest drop failed: {}", r_drop.stderr));
        }
        let r_waves = cmd_plan_waves(&PlanWavesArgs {
            ledger: ledger.clone(),
            prefix: "st-plan".to_string(),
            repo: "other".to_string(),
            src_msg: None,
            priority: "p2".to_string(),
            waves: vec!["W1::why1".to_string(), "W2::why2".to_string()],
            backlog_all: false,
            falsification: String::new(),
            note: String::new(),
            event_id: String::new(),
            now: Some("1800000230".to_string()),
            json: false,
        });
        if r_waves.exit_code != 0 {
            return Err(format!("selftest plan-waves failed: {}", r_waves.stderr));
        }
        let r_chk = cmd_check(&CheckArgs {
            ledger: ledger.clone(),
            stale_hours: 2.0,
            inbox: String::new(),
            now: Some("1800000240".to_string()),
            json: false,
        });
        if r_chk.exit_code != 0 {
            return Err(format!("selftest check failed: {} {}", r_chk.stdout, r_chk.stderr));
        }
        let r_mir = cmd_mirror(&MirrorArgs {
            ledger: ledger.clone(),
            dst: mirror_dst.clone(),
            redact_home: true,
            check_only: false,
            commit: false,
            repo_dir: None,
            json: false,
        });
        if r_mir.exit_code != 0 {
            return Err(format!("selftest mirror failed: {}", r_mir.stderr));
        }
        let mir_raw = fs::read_to_string(&mirror_dst).map_err(|e| e.to_string())?;
        if mir_raw.contains(&fake_sk) {
            return Err("selftest mirror leaked secret".to_string());
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&root);
    res
}
