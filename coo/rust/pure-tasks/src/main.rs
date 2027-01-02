//! `pure-tasks` CLI binary — zero-dependency task commitment ledger with OpenSpec & tree UX.

use pure_common::fs::expand_tilde;
use pure_fsm::task_fsm::{TaskEvent, TaskState};
use pure_tasks::ledger::{
    AcceptArgs, AddArgs, CheckArgs, ClaimArgs, CmdOutput, DEFAULT_LEASE_TTL, LinkMsgArgs, ListArgs,
    MirrorArgs, NextArgs, PlanWavesArgs, ReasonEventArgs, SetArgs, ShowArgs, SimpleEventArgs,
    TargetEventArgs, TerminalEventArgs, cmd_accept, cmd_add, cmd_block_owner, cmd_check, cmd_claim,
    cmd_expire_lease, cmd_link_msg, cmd_list, cmd_mirror, cmd_next, cmd_plan_waves, cmd_promote,
    cmd_reject, cmd_reopen, cmd_set, cmd_show, cmd_submit_review, cmd_terminal_event, cmd_unblock,
    resolve_ledger,
};
use pure_tasks::run_tasks_selftest;
use std::env;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage: pure-tasks [--ledger <path>] [--selftest] <subcommand> [args...]\n\
         subcommands:\n\
         \x20 add | plan-waves | set | accept | link-msg\n\
         \x20 claim | promote | submit-review | approve | complete | drop | reject\n\
         \x20 block-owner | unblock | reopen | expire-lease\n\
         \x20 next | list | tree | show | check | mirror"
    );
}

fn take_opt_val<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    if let Some((_, val)) = args[*idx].split_once('=') {
        return Ok(val);
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn flag_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(k, _)| k)
}

/// Extracts optional leading global flags (`--ledger`, `--selftest`, `-h`/`--help`) and splits
/// out subcommand + remaining arguments. `--ledger` is also accepted inside subcommand args.
fn run_cli(raw_args: &[String]) -> CmdOutput {
    if raw_args.is_empty() {
        print_usage();
        return CmdOutput::fail(2, "");
    }

    let mut global_ledger: Option<String> = None;
    let mut i = 0usize;
    let mut subcmd: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();

    while i < raw_args.len() {
        let cur = &raw_args[i];
        if subcmd.is_none() {
            match flag_name(cur) {
                "--selftest" => {
                    return match run_tasks_selftest() {
                        Ok(()) => CmdOutput::ok("SELFTEST PASS pure-tasks\n"),
                        Err(e) => CmdOutput::fail(1, format!("SELFTEST FAIL pure-tasks: {e}\n")),
                    };
                }
                "-h" | "--help" => {
                    print_usage();
                    return CmdOutput::ok("");
                }
                "--ledger" => match take_opt_val(raw_args, &mut i, "--ledger") {
                    Ok(v) => global_ledger = Some(v.to_string()),
                    Err(e) => return CmdOutput::fail(2, format!("error: {e}\n")),
                },
                s if s.starts_with('-') => {
                    return CmdOutput::fail(2, format!("error: unknown global option '{s}'\n"));
                }
                _ => {
                    subcmd = Some(cur.clone());
                }
            }
        } else {
            rest.push(cur.clone());
        }
        i += 1;
    }

    let Some(cmd) = subcmd else {
        print_usage();
        return CmdOutput::fail(2, "");
    };

    match cmd.as_str() {
        "add" => parse_and_run_add(&rest, global_ledger),
        "plan-waves" => parse_and_run_plan_waves(&rest, global_ledger),
        "set" => parse_and_run_set(&rest, global_ledger),
        "accept" => parse_and_run_accept(&rest, global_ledger),
        "link-msg" => parse_and_run_link_msg(&rest, global_ledger),
        "claim" => parse_and_run_claim(&rest, global_ledger),
        "promote" => parse_and_run_simple(&rest, global_ledger, cmd_promote),
        "submit-review" => parse_and_run_simple(&rest, global_ledger, cmd_submit_review),
        "expire-lease" => parse_and_run_simple(&rest, global_ledger, cmd_expire_lease),
        "approve" => parse_and_run_terminal(
            &rest,
            global_ledger,
            TaskEvent::Approve,
            TaskState::Done,
            "APPROVED",
        ),
        "complete" => parse_and_run_terminal(
            &rest,
            global_ledger,
            TaskEvent::Complete,
            TaskState::Done,
            "COMPLETED",
        ),
        "drop" => parse_and_run_terminal(
            &rest,
            global_ledger,
            TaskEvent::Drop,
            TaskState::Dropped,
            "DROPPED",
        ),
        "reject" => parse_and_run_reason(&rest, global_ledger, cmd_reject),
        "block-owner" => parse_and_run_reason(&rest, global_ledger, cmd_block_owner),
        "unblock" => parse_and_run_target(&rest, global_ledger, cmd_unblock),
        "reopen" => parse_and_run_target(&rest, global_ledger, cmd_reopen),
        "next" => parse_and_run_next(&rest, global_ledger),
        "list" => parse_and_run_list(&rest, global_ledger, false),
        "tree" => parse_and_run_list(&rest, global_ledger, true),
        "show" => parse_and_run_show(&rest, global_ledger),
        "check" => parse_and_run_check(&rest, global_ledger),
        "mirror" => parse_and_run_mirror(&rest, global_ledger),
        other => CmdOutput::fail(2, format!("error: unknown subcommand '{other}'\n")),
    }
}

fn parse_and_run_add(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut id = None;
    let mut title = None;
    let mut src_msg: Option<Vec<String>> = None;
    let mut repo = String::new();
    let mut status = "open".to_string();
    let mut priority = "p2".to_string();
    let mut depends_on: Option<Vec<String>> = None;
    let mut why = String::new();
    let mut falsification = String::new();
    let mut note = String::new();
    let mut goal = None;
    let mut scope = None;
    let mut acceptance = Vec::new();
    let mut adr = None;
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--title" => take_opt_val(args, &mut i, name).map(|v| title = Some(v.to_string())),
            "--src-msg" => take_opt_val(args, &mut i, name).map(|v| {
                src_msg.get_or_insert_with(Vec::new).push(v.to_string());
            }),
            "--repo" => take_opt_val(args, &mut i, name).map(|v| repo = v.to_string()),
            "--status" => take_opt_val(args, &mut i, name).map(|v| status = v.to_string()),
            "--priority" => take_opt_val(args, &mut i, name).map(|v| priority = v.to_string()),
            "--depends-on" | "--blocked-by" => take_opt_val(args, &mut i, name).map(|v| {
                depends_on.get_or_insert_with(Vec::new).push(v.to_string());
            }),
            "--why" => take_opt_val(args, &mut i, name).map(|v| why = v.to_string()),
            "--falsification" => {
                take_opt_val(args, &mut i, name).map(|v| falsification = v.to_string())
            }
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--goal" => take_opt_val(args, &mut i, name).map(|v| goal = Some(v.to_string())),
            "--scope" => take_opt_val(args, &mut i, name).map(|v| scope = Some(v.to_string())),
            "--accept" | "--acceptance" => {
                take_opt_val(args, &mut i, name).map(|v| acceptance.push(v.to_string()))
            }
            "--adr" => take_opt_val(args, &mut i, name).map(|v| adr = Some(v.to_string())),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}' for add")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    let Some(title) = title else {
        return CmdOutput::fail(2, "error: missing required --title\n");
    };
    cmd_add(&AddArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        title,
        src_msg,
        repo,
        status,
        priority,
        depends_on,
        why,
        falsification,
        note,
        goal,
        scope,
        acceptance,
        adr,
        event_id,
        now,
    })
}

fn parse_and_run_plan_waves(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut prefix = None;
    let mut repo = String::new();
    let mut src_msg: Option<Vec<String>> = None;
    let mut priority = "p2".to_string();
    let mut waves = Vec::new();
    let mut backlog_all = false;
    let mut falsification = String::new();
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--prefix" => take_opt_val(args, &mut i, name).map(|v| prefix = Some(v.to_string())),
            "--repo" => take_opt_val(args, &mut i, name).map(|v| repo = v.to_string()),
            "--src-msg" => take_opt_val(args, &mut i, name).map(|v| {
                src_msg.get_or_insert_with(Vec::new).push(v.to_string());
            }),
            "--priority" => take_opt_val(args, &mut i, name).map(|v| priority = v.to_string()),
            "--wave" => take_opt_val(args, &mut i, name).map(|v| waves.push(v.to_string())),
            "--backlog-all" => {
                backlog_all = true;
                Ok(())
            }
            "--falsification" => {
                take_opt_val(args, &mut i, name).map(|v| falsification = v.to_string())
            }
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            "--json" => {
                json = true;
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for plan-waves")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(prefix) = prefix else {
        return CmdOutput::fail(2, "error: missing required --prefix\n");
    };
    cmd_plan_waves(&PlanWavesArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        prefix,
        repo,
        src_msg,
        priority,
        waves,
        backlog_all,
        falsification,
        note,
        event_id,
        now,
        json,
    })
}

fn parse_and_run_set(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut id = None;
    let mut status = None;
    let mut src_msg: Option<Vec<String>> = None;
    let mut evidence = String::new();
    let mut note = String::new();
    let mut priority = None;
    let mut depends_on: Option<Vec<String>> = None;
    let mut why = None;
    let mut falsification = None;
    let mut goal = None;
    let mut scope = None;
    let mut acceptance_add = Vec::new();
    let mut accept_done = Vec::new();
    let mut accept_undone = Vec::new();
    let mut adr = None;
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--status" => take_opt_val(args, &mut i, name).map(|v| status = Some(v.to_string())),
            "--src-msg" => take_opt_val(args, &mut i, name).map(|v| {
                src_msg.get_or_insert_with(Vec::new).push(v.to_string());
            }),
            "--evidence" => take_opt_val(args, &mut i, name).map(|v| evidence = v.to_string()),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--priority" => {
                take_opt_val(args, &mut i, name).map(|v| priority = Some(v.to_string()))
            }
            "--depends-on" | "--blocked-by" => take_opt_val(args, &mut i, name).map(|v| {
                depends_on.get_or_insert_with(Vec::new).push(v.to_string());
            }),
            "--why" => take_opt_val(args, &mut i, name).map(|v| why = Some(v.to_string())),
            "--falsification" => {
                take_opt_val(args, &mut i, name).map(|v| falsification = Some(v.to_string()))
            }
            "--goal" => take_opt_val(args, &mut i, name).map(|v| goal = Some(v.to_string())),
            "--scope" => take_opt_val(args, &mut i, name).map(|v| scope = Some(v.to_string())),
            "--accept" | "--acceptance" => {
                take_opt_val(args, &mut i, name).map(|v| acceptance_add.push(v.to_string()))
            }
            "--accept-done" => {
                take_opt_val(args, &mut i, name).map(|v| accept_done.push(v.to_string()))
            }
            "--accept-undone" => {
                take_opt_val(args, &mut i, name).map(|v| accept_undone.push(v.to_string()))
            }
            "--adr" => take_opt_val(args, &mut i, name).map(|v| adr = Some(v.to_string())),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}' for set")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    cmd_set(&SetArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        status,
        src_msg,
        evidence,
        note,
        priority,
        depends_on,
        why,
        falsification,
        goal,
        scope,
        acceptance_add,
        accept_done,
        accept_undone,
        adr,
        event_id,
        now,
    })
}

fn parse_and_run_accept(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut id = None;
    let mut done = Vec::new();
    let mut undone = Vec::new();
    let mut add = Vec::new();
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--done" => take_opt_val(args, &mut i, name).map(|v| done.push(v.to_string())),
            "--undone" => take_opt_val(args, &mut i, name).map(|v| undone.push(v.to_string())),
            "--add" => take_opt_val(args, &mut i, name).map(|v| add.push(v.to_string())),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            "--json" => {
                json = true;
                Ok(())
            }
            other if !other.starts_with('-') && id.is_none() => {
                id = Some(args[i].clone());
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for accept")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    cmd_accept(&AcceptArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        done,
        undone,
        add,
        note,
        event_id,
        now,
        json,
    })
}

fn parse_and_run_link_msg(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut id = None;
    let mut src_msg: Option<Vec<String>> = None;
    let mut since = String::new();
    let mut until = String::new();
    let mut inbox = String::new();
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--src-msg" => take_opt_val(args, &mut i, name).map(|v| {
                src_msg.get_or_insert_with(Vec::new).push(v.to_string());
            }),
            "--since" => take_opt_val(args, &mut i, name).map(|v| since = v.to_string()),
            "--until" => take_opt_val(args, &mut i, name).map(|v| until = v.to_string()),
            "--inbox" => take_opt_val(args, &mut i, name).map(|v| inbox = v.to_string()),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            "--json" => {
                json = true;
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for link-msg")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    cmd_link_msg(&LinkMsgArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        src_msg,
        since,
        until,
        inbox,
        note,
        event_id,
        now,
        json,
    })
}

fn parse_and_run_claim(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut id = None;
    let mut owner = None;
    let mut ttl = DEFAULT_LEASE_TTL;
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--owner" => take_opt_val(args, &mut i, name).map(|v| owner = Some(v.to_string())),
            "--ttl" => take_opt_val(args, &mut i, name).and_then(|v| {
                v.parse::<i64>()
                    .map(|n| ttl = n)
                    .map_err(|_| format!("invalid --ttl integer '{v}'"))
            }),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}' for claim")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    let Some(owner) = owner else {
        return CmdOutput::fail(2, "error: missing required --owner\n");
    };
    cmd_claim(&ClaimArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        owner,
        ttl,
        note,
        event_id,
        now,
    })
}

fn parse_and_run_simple(
    args: &[String],
    mut ledger: Option<String>,
    func: fn(&SimpleEventArgs) -> CmdOutput,
) -> CmdOutput {
    let mut id = None;
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    func(&SimpleEventArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        note,
        event_id,
        now,
    })
}

fn parse_and_run_terminal(
    args: &[String],
    mut ledger: Option<String>,
    event: TaskEvent,
    target: TaskState,
    label: &str,
) -> CmdOutput {
    let mut id = None;
    let mut evidence = String::new();
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--evidence" => take_opt_val(args, &mut i, name).map(|v| evidence = v.to_string()),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    cmd_terminal_event(
        &TerminalEventArgs {
            ledger: resolve_ledger(ledger.as_deref()),
            id,
            evidence,
            note,
            event_id,
            now,
        },
        event,
        target,
        label,
    )
}

fn parse_and_run_reason(
    args: &[String],
    mut ledger: Option<String>,
    func: fn(&ReasonEventArgs) -> CmdOutput,
) -> CmdOutput {
    let mut id = None;
    let mut reason = String::new();
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--reason" => take_opt_val(args, &mut i, name).map(|v| reason = v.to_string()),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    func(&ReasonEventArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        reason,
        note,
        event_id,
        now,
    })
}

fn parse_and_run_target(
    args: &[String],
    mut ledger: Option<String>,
    func: fn(&TargetEventArgs) -> CmdOutput,
) -> CmdOutput {
    let mut id = None;
    let mut to = "backlog".to_string();
    let mut reason = String::new();
    let mut note = String::new();
    let mut event_id = String::new();
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--to" => take_opt_val(args, &mut i, name).map(|v| to = v.to_string()),
            "--reason" => take_opt_val(args, &mut i, name).map(|v| reason = v.to_string()),
            "--note" => take_opt_val(args, &mut i, name).map(|v| note = v.to_string()),
            "--event-id" => take_opt_val(args, &mut i, name).map(|v| event_id = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required --id\n");
    };
    func(&TargetEventArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        to,
        reason,
        note,
        event_id,
        now,
    })
}

fn parse_and_run_next(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut repo = String::new();
    let mut now = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--repo" => take_opt_val(args, &mut i, name).map(|v| repo = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            "--json" => {
                json = true;
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for next")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    cmd_next(&NextArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        repo,
        now,
        json,
    })
}

fn parse_and_run_list(
    args: &[String],
    mut ledger: Option<String>,
    default_tree: bool,
) -> CmdOutput {
    let mut seen_open = false;
    let mut seen_all = false;
    let mut repo = None;
    let mut status = None;
    let mut tree = default_tree;
    let mut verbose = false;
    let mut json = false;
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--open" => {
                seen_open = true;
                Ok(())
            }
            "--all" => {
                seen_all = true;
                Ok(())
            }
            "--repo" => take_opt_val(args, &mut i, name).map(|v| repo = Some(v.to_string())),
            "--status" => take_opt_val(args, &mut i, name).map(|v| status = Some(v.to_string())),
            "--tree" => {
                tree = true;
                Ok(())
            }
            "--verbose" | "-v" => {
                verbose = true;
                Ok(())
            }
            "--json" => {
                json = true;
                Ok(())
            }
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other => Err(format!("unknown argument '{other}'")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    if seen_open && seen_all {
        return CmdOutput::fail(2, "error: --open and --all are mutually exclusive\n");
    }

    cmd_list(&ListArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        show_all: seen_all,
        repo,
        status,
        tree,
        verbose,
        json,
        now,
        force_color: None,
    })
}

fn parse_and_run_show(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut id = None;
    let mut json = false;
    let mut now = None;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--id" => take_opt_val(args, &mut i, name).map(|v| id = Some(v.to_string())),
            "--json" => {
                json = true;
                Ok(())
            }
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            other if !other.starts_with('-') && id.is_none() => {
                id = Some(args[i].clone());
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for show")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(id) = id else {
        return CmdOutput::fail(2, "error: missing required task <id> (or --id <id>)\n");
    };
    cmd_show(&ShowArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        id,
        json,
        now,
        force_color: None,
    })
}

fn parse_and_run_check(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut stale_hours = 2.0f64;
    let mut inbox = String::new();
    let mut now = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--stale-hours" => take_opt_val(args, &mut i, name).and_then(|v| {
                v.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| stale_hours = f)
                    .ok_or_else(|| format!("invalid --stale-hours value '{v}'"))
            }),
            "--inbox" => take_opt_val(args, &mut i, name).map(|v| inbox = v.to_string()),
            "--now" => take_opt_val(args, &mut i, name).map(|v| now = Some(v.to_string())),
            "--json" => {
                json = true;
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for check")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    cmd_check(&CheckArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        stale_hours,
        inbox,
        now,
        json,
    })
}

fn parse_and_run_mirror(args: &[String], mut ledger: Option<String>) -> CmdOutput {
    let mut dst = None;
    let mut redact_home = false;
    let mut check_only = false;
    let mut commit = false;
    let mut repo_dir = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            print_usage();
            return CmdOutput::ok("");
        }
        let name = flag_name(&args[i]);
        let res: Result<(), String> = match name {
            "--ledger" => take_opt_val(args, &mut i, name).map(|v| ledger = Some(v.to_string())),
            "--dst" => take_opt_val(args, &mut i, name).map(|v| dst = Some(v.to_string())),
            "--redact-home" => {
                redact_home = true;
                Ok(())
            }
            "--check-only" => {
                check_only = true;
                Ok(())
            }
            "--commit" => {
                commit = true;
                Ok(())
            }
            "--repo-dir" => {
                take_opt_val(args, &mut i, name).map(|v| repo_dir = Some(v.to_string()))
            }
            "--json" => {
                json = true;
                Ok(())
            }
            other => Err(format!("unknown argument '{other}' for mirror")),
        };
        if let Err(e) = res {
            return CmdOutput::fail(2, format!("error: {e}\n"));
        }
        i += 1;
    }

    let Some(dst_str) = dst else {
        return CmdOutput::fail(2, "error: missing required --dst\n");
    };
    cmd_mirror(&MirrorArgs {
        ledger: resolve_ledger(ledger.as_deref()),
        dst: expand_tilde(&dst_str),
        redact_home,
        check_only,
        commit,
        repo_dir,
        json,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = run_cli(&args);
    if !res.stdout.is_empty() {
        print!("{}", res.stdout);
    }
    if !res.stderr.is_empty() {
        eprint!("{}", res.stderr);
    }
    ExitCode::from(res.exit_code)
}
