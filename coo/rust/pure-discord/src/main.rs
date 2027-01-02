use pure_discord::config::Config;
use pure_discord::daemon::{
    DEFAULT_NO_SETTLE_GUARD_SECS, DaemonOptions, STOP_REQUESTED, clear_no_settle_window,
    clear_pending_seen_for_message, clear_thinking_seen_for_message, evaluate_health,
    format_history_human, format_history_json, install_signal_handlers, mark_no_settle_window,
    read_history_tail, run_daemon_dry_run, run_daemon_loop, update_pending_seen_status,
    update_pending_seen_status_with_target, write_typing_stop_signal,
};
use pure_discord::discord::{
    CHANNEL_TOPIC_MIN_INTERVAL_S, KeepAliveTransport, MAX_CHUNK_CHARS, build_send_payload,
    build_send_payload_with_attachments, chunk_message, format_emojis_list_json, load_attachments,
    load_bot_token, resolve_reaction_token, send_message_with_attachments_opts, send_reactions,
    sync_channel_topic_if_due, sync_guild_emojis, validate_snowflake_id,
};
use pure_discord::store::{
    apply_status, now_unix_secs, read_snapshot_or_default, reconcile_presence,
};
use pure_fsm::{build_mermaid, redact_secrets, verify_model};
use std::env;
use std::io::{self, Read};
#[cfg(test)]
use std::io::Write;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(test)]
use std::process::{Command as ProcCommand, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
fn strict_reply_lint_enabled_from(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "no")
    )
}

#[cfg(test)]
fn evaluate_reply_lint(bin: Option<&Path>, text: &str, strict: bool) -> (Option<String>, bool) {
    let Some(path) = bin else {
        let msg = "reply-lint binary missing".to_string();
        eprintln!("warning: {msg}");
        return (Some(msg), strict);
    };
    let mut child = match ProcCommand::new(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => return (Some(format!("reply-lint error: {err}")), strict),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes());
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(err) => return (Some(format!("reply-lint error: {err}")), strict),
    };
    if out.status.success() {
        return (None, false);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{}{}", stdout.trim(), {
        let se = stderr.trim();
        if !stdout.trim().is_empty() && !se.is_empty() {
            format!(" {se}")
        } else {
            se.to_string()
        }
    });
    let detail: String = if combined.is_empty() {
        format!("exit {:?}", out.status.code())
    } else {
        combined.chars().take(400).collect()
    };
    (Some(format!("reply-lint: {detail}")), strict)
}

/// Embedded fail-closed reply-lint gate using `pure-reply-lint` directly (no subprocess or env override).
fn evaluate_embedded_reply_lint_with_banned(
    text: &str,
    banned: Result<Vec<pure_reply_lint::BannedTerm>, String>,
) -> (Option<String>, bool) {
    let terms = match banned {
        Ok(t) => t,
        Err(err) => {
            return (Some(format!("reply-lint config error: {err}")), true);
        }
    };
    let hits = pure_reply_lint::lint_text_with_banned(text, "-", &terms);
    if hits.is_empty() {
        return (None, false);
    }
    let detail: String = hits.join(" ").chars().take(400).collect();
    (Some(format!("reply-lint: {detail}")), true)
}

fn evaluate_embedded_reply_lint(text: &str) -> (Option<String>, bool) {
    // Why: ignore PURE_BANNED_TERMS_FILE so runtime env vars cannot substitute an empty/permissive ban list.
    evaluate_embedded_reply_lint_with_banned(text, pure_reply_lint::load_default_banned_terms_checked())
}

fn resolve_send_react_tokens(
    reply_to: Option<&str>,
    react_emojis: &[String],
    no_settle: bool,
    no_react: bool,
) -> Vec<String> {
    if !react_emojis.is_empty() {
        return react_emojis.to_vec();
    }
    if reply_to.is_some() && !no_settle && !no_react {
        return vec!["mood:ack".to_string()];
    }
    Vec::new()
}

fn append_json_react_outcome(
    base_json: &str,
    react_ok: Option<bool>,
    react_emojis: &[String],
    react_error: Option<&str>,
) -> String {
    let Some(ok) = react_ok else {
        return base_json.to_string();
    };
    let Some(prefix) = base_json.strip_suffix('}') else {
        return base_json.to_string();
    };
    let mut out = String::from(prefix);
    out.push_str(if ok {
        ",\"react_ok\":true"
    } else {
        ",\"react_ok\":false"
    });
    if ok && !react_emojis.is_empty() {
        out.push_str(",\"react_emojis\":[");
        for (idx, em) in react_emojis.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            pure_discord::json::push_json_str(&mut out, em);
        }
        out.push(']');
    }
    if let Some(err) = react_error {
        out.push_str(",\"react_error\":");
        pure_discord::json::push_json_str(&mut out, err);
    }
    out.push('}');
    out
}

fn append_json_warning(base_json: &str, warning: Option<&str>) -> String {
    let Some(w) = warning else {
        return base_json.to_string();
    };
    let Some(prefix) = base_json.strip_suffix('}') else {
        return base_json.to_string();
    };
    let mut out = String::from(prefix);
    out.push_str(",\"warning\":");
    pure_discord::json::push_json_str(&mut out, w);
    out.push('}');
    out
}

fn print_usage() {
    eprintln!(
        "usage:\n  \
         pure-discord state [--json|--mermaid]\n  \
         pure-discord status <working|warn|done> [--reason TEXT] [--msg ID]\n  \
         pure-discord reconcile\n  \
         pure-discord verify\n  \
         pure-discord health [--json]\n  \
         pure-discord send [--reply-to ID] [--react EMOJI]... [--no-react] [--no-settle] [--file PATH]... [--dry-run] ([<TEXT...> | --stdin])\n  \
         pure-discord react <MSG_ID> <EMOJI> [EMOJI...]\n  \
         pure-discord emojis [list|sync]\n  \
         pure-discord typing-stop\n  \
         pure-discord history [N] [--json]\n  \
         pure-discord topic [--dry-run] [--min-interval SECS]\n  \
         pure-discord daemon [--dry-run]"
    );
}

#[derive(Debug, PartialEq)]
enum Command {
    State {
        as_json: bool,
        as_mermaid: bool,
    },
    Status {
        status_key: String,
        reason: String,
        msg_id: Option<String>,
    },
    Reconcile,
    Verify,
    Health {
        as_json: bool,
    },
    Send {
        reply_to: Option<String>,
        react_emojis: Vec<String>,
        no_react: bool,
        use_stdin: bool,
        no_settle: bool,
        dry_run: bool,
        files: Vec<PathBuf>,
        text: String,
    },
    React {
        message_id: String,
        emojis: Vec<String>,
    },
    Emojis {
        sync: bool,
    },
    TypingStop,
    History {
        limit: usize,
        as_json: bool,
    },
    Topic {
        dry_run: bool,
        min_interval_s: f64,
    },
    Daemon {
        dry_run: bool,
    },
    Help,
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some(sub) = args.first() else {
        return Err("missing subcommand".to_string());
    };
    let rest = &args[1..];
    match sub.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "state" => {
            let mut as_json = false;
            let mut as_mermaid = false;
            for arg in rest {
                match arg.as_str() {
                    "--json" => as_json = true,
                    "--mermaid" => as_mermaid = true,
                    other => {
                        return Err(format!(
                            "unknown state flag '{other}' (expected [--json | --mermaid])"
                        ));
                    }
                }
            }
            if as_json && as_mermaid {
                return Err("--json and --mermaid are mutually exclusive".to_string());
            }
            Ok(Command::State {
                as_json,
                as_mermaid,
            })
        }
        "status" => {
            let mut reason = String::new();
            let mut msg_id: Option<String> = None;
            let mut positional = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--reason" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--reason requires a value".to_string());
                    };
                    reason = val.clone();
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--reason=") {
                    reason = val.to_string();
                    i += 1;
                } else if arg == "--msg" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--msg requires a numeric message ID".to_string());
                    };
                    msg_id = Some(
                        validate_snowflake_id(val)
                            .map_err(|_| format!("invalid --msg '{val}' (expected numeric ID)"))?,
                    );
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--msg=") {
                    msg_id = Some(
                        validate_snowflake_id(val)
                            .map_err(|_| format!("invalid --msg '{val}' (expected numeric ID)"))?,
                    );
                    i += 1;
                } else if arg.starts_with('-') {
                    return Err(format!(
                        "unknown status flag '{arg}' (expected [--reason TEXT] [--msg ID])"
                    ));
                } else {
                    positional.push(arg.to_string());
                    i += 1;
                }
            }
            if positional.len() != 1 {
                return Err(
                    "status requires <working|warn|done> [--reason TEXT] [--msg ID]".to_string(),
                );
            }
            let status_key = positional[0].trim().to_ascii_lowercase();
            if !matches!(status_key.as_str(), "working" | "warn" | "done") {
                return Err(format!(
                    "invalid status '{}' (expected working|warn|done)",
                    positional[0]
                ));
            }
            Ok(Command::Status {
                status_key,
                reason,
                msg_id,
            })
        }
        "reconcile" => {
            if !rest.is_empty() {
                return Err(format!("unexpected argument '{}' for reconcile", rest[0]));
            }
            Ok(Command::Reconcile)
        }
        "verify" => {
            if !rest.is_empty() {
                return Err(format!("unexpected argument '{}' for verify", rest[0]));
            }
            Ok(Command::Verify)
        }
        "health" => {
            let mut as_json = false;
            for arg in rest {
                match arg.as_str() {
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag '{other}' for health")),
                }
            }
            Ok(Command::Health { as_json })
        }
        "send" => {
            let mut reply_to: Option<String> = None;
            let mut react_emojis: Vec<String> = Vec::new();
            let mut no_react = false;
            let mut use_stdin = false;
            let mut no_settle = false;
            let mut dry_run = false;
            let mut files: Vec<PathBuf> = Vec::new();
            let mut positional: Vec<String> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--reply-to" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--reply-to requires a numeric message ID".to_string());
                    };
                    reply_to = Some(
                        validate_snowflake_id(val)
                            .map_err(|_| format!("invalid --reply-to '{val}' (expected numeric ID)"))?,
                    );
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--reply-to=") {
                    reply_to = Some(
                        validate_snowflake_id(val)
                            .map_err(|_| format!("invalid --reply-to '{val}' (expected numeric ID)"))?,
                    );
                    i += 1;
                } else if arg == "--react" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--react requires an emoji or mood token".to_string());
                    };
                    resolve_reaction_token(val, 0).map_err(|e| e.to_string())?;
                    react_emojis.push(val.clone());
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--react=") {
                    resolve_reaction_token(val, 0).map_err(|e| e.to_string())?;
                    react_emojis.push(val.to_string());
                    i += 1;
                } else if arg == "--file" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--file requires a path".to_string());
                    };
                    if val.is_empty() {
                        return Err("--file requires a non-empty path".to_string());
                    }
                    files.push(PathBuf::from(val));
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--file=") {
                    if val.is_empty() {
                        return Err("--file requires a non-empty path".to_string());
                    }
                    files.push(PathBuf::from(val));
                    i += 1;
                } else if arg == "--no-react" {
                    no_react = true;
                    i += 1;
                } else if arg == "--stdin" {
                    use_stdin = true;
                    i += 1;
                } else if arg == "--no-settle" {
                    no_settle = true;
                    i += 1;
                } else if arg == "--dry-run" {
                    dry_run = true;
                    i += 1;
                } else if arg == "--" {
                    positional.extend(rest[i + 1..].iter().cloned());
                    break;
                } else if arg.starts_with('-') {
                    return Err(format!(
                        "unknown send flag '{arg}' (expected [--reply-to ID] [--react EMOJI] [--no-react] [--no-settle] [--file PATH] [--dry-run] [--stdin])"
                    ));
                } else {
                    positional.push(arg.to_string());
                    i += 1;
                }
            }
            if !react_emojis.is_empty() && no_react {
                return Err("--react and --no-react are mutually exclusive".to_string());
            }
            if use_stdin && !positional.is_empty() {
                return Err("--stdin and positional TEXT are mutually exclusive".to_string());
            }
            if !use_stdin && positional.is_empty() && files.is_empty() {
                return Err("send requires <TEXT...>, --stdin, or --file <PATH>".to_string());
            }
            Ok(Command::Send {
                reply_to,
                react_emojis,
                no_react,
                use_stdin,
                no_settle,
                dry_run,
                files,
                text: positional.join(" "),
            })
        }
        "react" => {
            if rest.len() < 2 {
                return Err("react requires <MSG_ID> <EMOJI> [EMOJI...]".to_string());
            }
            let message_id = validate_snowflake_id(&rest[0])
                .map_err(|_| format!("invalid message_id '{}' (expected numeric ID)", rest[0]))?;
            for raw in &rest[1..] {
                resolve_reaction_token(raw, 0).map_err(|e| e.to_string())?;
            }
            Ok(Command::React {
                message_id,
                emojis: rest[1..].to_vec(),
            })
        }
        "emojis" => {
            if rest.len() > 1 {
                return Err("emojis usage: emojis [list|sync]".to_string());
            }
            let sub_em = rest.first().map(|s| s.trim().to_ascii_lowercase());
            match sub_em.as_deref() {
                None | Some("list") => Ok(Command::Emojis { sync: false }),
                Some("sync") => Ok(Command::Emojis { sync: true }),
                Some(other) => Err(format!(
                    "unknown emojis action '{other}' (expected list or sync)"
                )),
            }
        }
        "typing-stop" => {
            if !rest.is_empty() {
                return Err(format!("unexpected argument '{}' for typing-stop", rest[0]));
            }
            Ok(Command::TypingStop)
        }
        "history" => {
            let mut limit = 20usize;
            let mut as_json = false;
            let mut saw_limit = false;
            for arg in rest {
                if arg == "--json" {
                    as_json = true;
                } else if !saw_limit && arg.bytes().all(|b| b.is_ascii_digit()) && !arg.is_empty() {
                    let parsed: usize = arg
                        .parse()
                        .map_err(|_| format!("invalid history count '{arg}'"))?;
                    limit = parsed.clamp(1, 500);
                    saw_limit = true;
                } else {
                    return Err(format!(
                        "unknown history argument '{arg}' (expected [N] [--json])"
                    ));
                }
            }
            Ok(Command::History { limit, as_json })
        }
        "topic" => {
            let mut dry_run = false;
            let mut min_interval_s = CHANNEL_TOPIC_MIN_INTERVAL_S;
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--dry-run" {
                    dry_run = true;
                    i += 1;
                } else if arg == "--min-interval" {
                    let Some(val) = rest.get(i + 1) else {
                        return Err("--min-interval requires a non-negative number".to_string());
                    };
                    min_interval_s = parse_non_negative_f64(val, "--min-interval")?;
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--min-interval=") {
                    min_interval_s = parse_non_negative_f64(val, "--min-interval")?;
                    i += 1;
                } else {
                    return Err(format!(
                        "unknown topic flag '{arg}' (expected [--dry-run] [--min-interval SECS])"
                    ));
                }
            }
            Ok(Command::Topic {
                dry_run,
                min_interval_s,
            })
        }
        "daemon" => {
            let mut dry_run = false;
            for arg in rest {
                match arg.as_str() {
                    "--dry-run" => dry_run = true,
                    other => {
                        return Err(format!(
                            "unknown daemon flag '{other}' (expected [--dry-run])"
                        ));
                    }
                }
            }
            Ok(Command::Daemon { dry_run })
        }
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn parse_non_negative_f64(raw: &str, flag: &str) -> Result<f64, String> {
    let val: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid value '{raw}' for {flag}"))?;
    if !val.is_finite() || val < 0.0 {
        return Err(format!("{flag} must be a finite non-negative number"));
    }
    Ok(val)
}

fn format_state_human(snap: &pure_fsm::ChatSnapshot) -> String {
    let prev_s = snap.prev_state.map_or("-", pure_fsm::ChatState::as_str);
    let mid_s = if snap.message_id.is_empty() {
        "-"
    } else {
        &snap.message_id
    };
    let why_s = if snap.reason.is_empty() {
        "-"
    } else {
        &snap.reason
    };
    let tasks_s = if snap.active_tasks.is_empty() {
        "0".to_string()
    } else {
        let ids: Vec<&str> = snap.active_tasks.keys().map(String::as_str).collect();
        format!("{} [{}]", ids.len(), ids.join(","))
    };

    let mut out = format!(
        "state={} prev={} seq={} active_tasks={} msg={} ts={} reason={}\n",
        snap.state, prev_s, snap.seq, tasks_s, mid_s, snap.ts, why_s
    );
    let start = snap.history.len().saturating_sub(8);
    for ent in snap.history.iter().skip(start) {
        let e_mid = if ent.message_id.is_empty() {
            "-"
        } else {
            &ent.message_id
        };
        let e_why = if ent.reason.is_empty() {
            "-"
        } else {
            &ent.reason
        };
        out.push_str(&format!(
            "  #{} {} -> {} ({}) msg={} ts={}\n",
            ent.seq, ent.from, ent.to, e_why, e_mid, ent.ts
        ));
    }
    out
}

fn mood_seed_from_clock() -> usize {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| (d.as_nanos() as usize) ^ (std::process::id() as usize))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_usage();
            return ExitCode::from(1);
        }
    };

    let cfg = Config::load();
    match cmd {
        Command::Help => {
            print_usage();
            ExitCode::SUCCESS
        }
        Command::State {
            as_json,
            as_mermaid,
        } => {
            if as_mermaid {
                print!("{}", build_mermaid());
                return ExitCode::SUCCESS;
            }
            let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
            if as_json {
                println!("{}", snap.to_json());
            } else {
                print!("{}", format_state_human(&snap));
            }
            ExitCode::SUCCESS
        }
        Command::Status {
            status_key,
            reason,
            msg_id,
        } => match apply_status(&cfg, &status_key, &reason) {
            Ok(res) => {
                if status_key == "done" {
                    clear_no_settle_window(&cfg.data_dir);
                }
                if let Some(token) = load_bot_token(&cfg) {
                    let transport = KeepAliveTransport::new();
                    let _ = update_pending_seen_status_with_target(
                        &cfg,
                        &token,
                        &transport,
                        &status_key,
                        now_unix_secs(),
                        msg_id.as_deref(),
                    );
                }
                println!("{}", res.to_json());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(1)
            }
        },
        Command::Reconcile => {
            let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
            match reconcile_presence(&snap, &cfg.presence_file) {
                Ok(res) => {
                    println!("{}", res.to_json());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Verify => match verify_model() {
            Ok(report) => {
                println!(
                    "ok={} states={} edges={} interleavings={}",
                    report.ok,
                    report.states_checked,
                    report.edges_checked,
                    report.interleavings_checked
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("verify failed: {err}");
                ExitCode::from(1)
            }
        },
        Command::Health { as_json } => {
            let report = evaluate_health(&cfg, now_unix_secs(), None, true);
            if as_json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.format_human());
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Command::Send {
            reply_to,
            react_emojis,
            no_react,
            use_stdin,
            no_settle,
            dry_run,
            files,
            text,
        } => {
            let effective_react =
                resolve_send_react_tokens(reply_to.as_deref(), &react_emojis, no_settle, no_react);
            let attachments = match load_attachments(&files) {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(1);
                }
            };
            let message_text = if use_stdin {
                let mut buf = String::new();
                if let Err(err) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed reading stdin: {err}");
                    return ExitCode::from(1);
                }
                buf
            } else {
                text
            };

            for ignored_var in [
                "PURE_DISCORD_STRICT_LINT",
                "PURE_DISCORD_REPLY_LINT_BIN",
                "PURE_BANNED_TERMS_FILE",
            ] {
                if env::var_os(ignored_var).is_some() {
                    eprintln!(
                        "warning: ignoring {ignored_var} (embedded strict reply-lint is mandatory)"
                    );
                }
            }
            let (lint_warning, lint_block) = evaluate_embedded_reply_lint(&message_text);
            if let Some(ref w) = lint_warning {
                eprintln!("warning: {w}");
            }
            if lint_block {
                if dry_run {
                    let mut w_json = String::new();
                    pure_discord::json::push_json_str(
                        &mut w_json,
                        lint_warning.as_deref().unwrap_or("reply-lint blocked"),
                    );
                    println!(
                        "{{\"ok\":false,\"dry_run\":true,\"blocked\":true,\"warning\":{w_json}}}"
                    );
                }
                return ExitCode::from(1);
            }

            if dry_run {
                let redacted = redact_secrets(&message_text);
                let mut chunks = chunk_message(&redacted, MAX_CHUNK_CHARS);
                if chunks.is_empty() {
                    if attachments.is_empty() {
                        eprintln!("error: message content is empty");
                        return ExitCode::from(1);
                    }
                    chunks.push(String::new());
                }
                let total_chunks = chunks.len();
                let mut payloads = Vec::with_capacity(total_chunks);
                for (idx, chunk) in chunks.iter().enumerate() {
                    let r = if idx == 0 { reply_to.as_deref() } else { None };
                    let chunk_atts = if idx + 1 == total_chunks {
                        attachments.as_slice()
                    } else {
                        &[]
                    };
                    let built = if chunk_atts.is_empty() {
                        build_send_payload(chunk, r)
                    } else {
                        build_send_payload_with_attachments(chunk, r, chunk_atts)
                    };
                    match built {
                        Ok(p) => payloads.push(p),
                        Err(err) => {
                            eprintln!("error: {err}");
                            return ExitCode::from(1);
                        }
                    }
                }
                let react_field = if !effective_react.is_empty() {
                    let mut buf = String::from(",\"react\":[");
                    for (idx, em) in effective_react.iter().enumerate() {
                        if idx > 0 {
                            buf.push(',');
                        }
                        pure_discord::json::push_json_str(&mut buf, em);
                    }
                    buf.push(']');
                    buf
                } else {
                    String::new()
                };
                let files_field = if !attachments.is_empty() {
                    let mut buf = String::from(",\"files\":[");
                    for (idx, att) in attachments.iter().enumerate() {
                        if idx > 0 {
                            buf.push(',');
                        }
                        buf.push_str("{\"filename\":");
                        pure_discord::json::push_json_str(&mut buf, &att.filename);
                        buf.push_str(",\"size\":");
                        buf.push_str(&att.bytes.len().to_string());
                        buf.push_str(",\"mime\":");
                        pure_discord::json::push_json_str(&mut buf, &att.mime_type);
                        buf.push('}');
                    }
                    buf.push(']');
                    buf
                } else {
                    String::new()
                };
                let base_json = format!(
                    "{{\"ok\":true,\"dry_run\":true,\"chunks\":{},\"payloads\":[{}]{react_field}{files_field}}}",
                    payloads.len(),
                    payloads.join(",")
                );
                println!("{}", append_json_warning(&base_json, lint_warning.as_deref()));
                return ExitCode::SUCCESS;
            }

            let Some(token) = load_bot_token(&cfg) else {
                eprintln!("error: DISCORD_BOT_TOKEN not configured");
                return ExitCode::from(1);
            };
            let transport = KeepAliveTransport::new();
            let send_started_ts = now_unix_secs();
            if no_settle {
                mark_no_settle_window(&cfg.data_dir, DEFAULT_NO_SETTLE_GUARD_SECS, send_started_ts);
            } else {
                clear_no_settle_window(&cfg.data_dir);
            }
            match send_message_with_attachments_opts(
                &cfg,
                &token,
                &transport,
                &message_text,
                reply_to.as_deref(),
                &attachments,
                send_started_ts,
                !no_settle,
            ) {
                Ok(res) => {
                    // Anchor typing-stop.ts and pending-seen cleanup to send_started_ts (captured
                    // BEFORE the HTTP roundtrip) so a brand-new user message arriving mid-HTTP is
                    // never suppressed by a post-HTTP timestamp.
                    write_typing_stop_signal(&cfg.data_dir, send_started_ts);
                    if !no_settle {
                        let _ = update_pending_seen_status(
                            &cfg,
                            &token,
                            &transport,
                            "done",
                            send_started_ts,
                        );
                    } else if let Some(ref target_mid) = reply_to {
                        let _ = clear_thinking_seen_for_message(
                            &cfg,
                            &token,
                            &transport,
                            target_mid,
                            send_started_ts,
                        );
                    }
                    let mut react_ok: Option<bool> = None;
                    let mut resolved_react_emojis: Vec<String> = Vec::new();
                    let mut react_error: Option<String> = None;
                    if !effective_react.is_empty()
                        && let Some(ref target_mid) = reply_to
                    {
                        match send_reactions(
                            &cfg,
                            &token,
                            &transport,
                            target_mid,
                            &effective_react,
                            mood_seed_from_clock(),
                        ) {
                            Ok(rr) => {
                                react_ok = Some(true);
                                resolved_react_emojis = rr.emojis;
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                eprintln!("warning: --react failed: {msg}");
                                react_ok = Some(false);
                                react_error = Some(msg);
                            }
                        }
                        let _ = clear_pending_seen_for_message(
                            &cfg,
                            &token,
                            &transport,
                            target_mid,
                            send_started_ts,
                        );
                    }
                    let with_react = append_json_react_outcome(
                        &res.to_json(),
                        react_ok,
                        &resolved_react_emojis,
                        react_error.as_deref(),
                    );
                    println!(
                        "{}",
                        append_json_warning(&with_react, lint_warning.as_deref())
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Command::React { message_id, emojis } => {
            let Some(token) = load_bot_token(&cfg) else {
                eprintln!("error: DISCORD_BOT_TOKEN not configured");
                return ExitCode::from(1);
            };
            let transport = KeepAliveTransport::new();
            match send_reactions(
                &cfg,
                &token,
                &transport,
                &message_id,
                &emojis,
                mood_seed_from_clock(),
            ) {
                Ok(res) => {
                    let now_ts = now_unix_secs();
                    write_typing_stop_signal(&cfg.data_dir, now_ts);
                    let _ = clear_pending_seen_for_message(&cfg, &token, &transport, &message_id, now_ts);
                    println!("{}", res.to_json());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Emojis { sync } => {
            if !sync {
                println!("{}", format_emojis_list_json(&cfg.data_dir));
                return ExitCode::SUCCESS;
            }
            let Some(token) = load_bot_token(&cfg) else {
                eprintln!("error: DISCORD_BOT_TOKEN not configured");
                return ExitCode::from(1);
            };
            let transport = KeepAliveTransport::new();
            match sync_guild_emojis(&cfg, &token, &transport, now_unix_secs()) {
                Ok(res) => {
                    println!("{}", res.to_json());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {}", redact_secrets(&err.to_string()));
                    ExitCode::from(1)
                }
            }
        }
        Command::TypingStop => {
            let now_ts = now_unix_secs();
            write_typing_stop_signal(&cfg.data_dir, now_ts);
            let cleared = if let Some(token) = load_bot_token(&cfg) {
                let transport = KeepAliveTransport::new();
                update_pending_seen_status(&cfg, &token, &transport, "done", now_ts).unwrap_or(0)
            } else {
                0
            };
            println!(
                "{{\"ok\":true,\"typing_stopped\":true,\"cleared_seen\":{cleared},\"clock\":\"epoch\"}}"
            );
            ExitCode::SUCCESS
        }
        Command::History { limit, as_json } => {
            let records = read_history_tail(&cfg.history_file, limit);
            if as_json {
                println!("{}", format_history_json(&records));
            } else {
                print!("{}", format_history_human(&records));
            }
            ExitCode::SUCCESS
        }
        Command::Topic {
            dry_run,
            min_interval_s,
        } => {
            let snap = read_snapshot_or_default(&cfg.state_snapshot_file);
            let token = if dry_run {
                None
            } else {
                load_bot_token(&cfg)
            };
            let transport = KeepAliveTransport::new();
            let outcome = sync_channel_topic_if_due(
                &cfg,
                &snap,
                token.as_ref(),
                &transport,
                now_unix_secs(),
                min_interval_s,
                dry_run,
            );
            println!("{}", outcome.to_json());
            if outcome.error.is_none() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Command::Daemon { dry_run } => {
            let transport = KeepAliveTransport::new();
            if dry_run {
                match run_daemon_dry_run(&cfg, &transport) {
                    Ok(report) => {
                        println!("{}", report.to_json());
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: {}", redact_secrets(&err.to_string()));
                        ExitCode::from(1)
                    }
                }
            } else {
                let Some(token) = load_bot_token(&cfg) else {
                    eprintln!("error: DISCORD_BOT_TOKEN not configured");
                    return ExitCode::from(1);
                };
                install_signal_handlers();
                let opts = DaemonOptions::production();
                match run_daemon_loop(&cfg, &token, &transport, &opts, &STOP_REQUESTED) {
                    Ok(0) => ExitCode::SUCCESS,
                    Ok(code) => ExitCode::from(code),
                    Err(err) => {
                        eprintln!("error: {}", redact_secrets(&err.to_string()));
                        ExitCode::from(1)
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parse_valid_cli_commands() {
        assert_eq!(
            parse_args(&s(&["state"])).unwrap(),
            Command::State {
                as_json: false,
                as_mermaid: false
            }
        );
        assert_eq!(
            parse_args(&s(&["state", "--json"])).unwrap(),
            Command::State {
                as_json: true,
                as_mermaid: false
            }
        );
        assert_eq!(
            parse_args(&s(&["state", "--mermaid"])).unwrap(),
            Command::State {
                as_json: false,
                as_mermaid: true
            }
        );
        assert_eq!(
            parse_args(&s(&["status", "working", "--reason", "fix bug"])).unwrap(),
            Command::Status {
                status_key: "working".to_string(),
                reason: "fix bug".to_string(),
                msg_id: None,
            }
        );
        assert_eq!(
            parse_args(&s(&["status", "--reason", "ok", "DONE", "--msg", "123456"])).unwrap(),
            Command::Status {
                status_key: "done".to_string(),
                reason: "ok".to_string(),
                msg_id: Some("123456".to_string()),
            }
        );
        assert_eq!(parse_args(&s(&["reconcile"])).unwrap(), Command::Reconcile);
        assert_eq!(parse_args(&s(&["verify"])).unwrap(), Command::Verify);
        assert_eq!(
            parse_args(&s(&["health", "--json"])).unwrap(),
            Command::Health { as_json: true }
        );
        assert_eq!(
            parse_args(&s(&["health"])).unwrap(),
            Command::Health { as_json: false }
        );

        assert_eq!(
            parse_args(&s(&["send", "--reply-to", "12345", "hello", "world"])).unwrap(),
            Command::Send {
                reply_to: Some("12345".to_string()),
                react_emojis: vec![],
                no_react: false,
                use_stdin: false,
                no_settle: false,
                dry_run: false,
                files: vec![],
                text: "hello world".to_string(),
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "send",
                "--reply-to",
                "12345",
                "--react",
                "⚡",
                "--react=mood:win",
                "done"
            ]))
            .unwrap(),
            Command::Send {
                reply_to: Some("12345".to_string()),
                react_emojis: s(&["⚡", "mood:win"]),
                no_react: false,
                use_stdin: false,
                no_settle: false,
                dry_run: false,
                files: vec![],
                text: "done".to_string(),
            }
        );
        assert_eq!(
            parse_args(&s(&["send", "--reply-to=999", "--stdin", "--dry-run"])).unwrap(),
            Command::Send {
                reply_to: Some("999".to_string()),
                react_emojis: vec![],
                no_react: false,
                use_stdin: true,
                no_settle: false,
                dry_run: true,
                files: vec![],
                text: String::new(),
            }
        );
        assert_eq!(
            parse_args(&s(&["send", "--no-settle", "alert"])).unwrap(),
            Command::Send {
                reply_to: None,
                react_emojis: vec![],
                no_react: false,
                use_stdin: false,
                no_settle: true,
                dry_run: false,
                files: vec![],
                text: "alert".to_string(),
            }
        );
        assert_eq!(
            parse_args(&s(&["send", "--reply-to", "12345", "--no-react", "plain"])).unwrap(),
            Command::Send {
                reply_to: Some("12345".to_string()),
                react_emojis: vec![],
                no_react: true,
                use_stdin: false,
                no_settle: false,
                dry_run: false,
                files: vec![],
                text: "plain".to_string(),
            }
        );
        assert!(
            parse_args(&s(&[
                "send",
                "--reply-to",
                "12345",
                "--react",
                "👌",
                "--no-react",
                "bad"
            ]))
            .is_err()
        );
        assert_eq!(
            parse_args(&s(&["emojis"])).unwrap(),
            Command::Emojis { sync: false }
        );
        assert_eq!(
            parse_args(&s(&["emojis", "list"])).unwrap(),
            Command::Emojis { sync: false }
        );
        assert_eq!(
            parse_args(&s(&["emojis", "sync"])).unwrap(),
            Command::Emojis { sync: true }
        );
        assert_eq!(
            parse_args(&s(&["typing-stop"])).unwrap(),
            Command::TypingStop
        );
        assert_eq!(
            parse_args(&s(&["history"])).unwrap(),
            Command::History {
                limit: 20,
                as_json: false
            }
        );
        assert_eq!(
            parse_args(&s(&["history", "5", "--json"])).unwrap(),
            Command::History {
                limit: 5,
                as_json: true
            }
        );
        assert_eq!(
            parse_args(&s(&["react", "987654321", "👌", "mood:win"])).unwrap(),
            Command::React {
                message_id: "987654321".to_string(),
                emojis: s(&["👌", "mood:win"]),
            }
        );
        assert_eq!(
            parse_args(&s(&["topic"])).unwrap(),
            Command::Topic {
                dry_run: false,
                min_interval_s: CHANNEL_TOPIC_MIN_INTERVAL_S,
            }
        );
        assert_eq!(
            parse_args(&s(&["topic", "--dry-run", "--min-interval", "60"])).unwrap(),
            Command::Topic {
                dry_run: true,
                min_interval_s: 60.0,
            }
        );
        assert_eq!(
            parse_args(&s(&["daemon"])).unwrap(),
            Command::Daemon { dry_run: false }
        );
        assert_eq!(
            parse_args(&s(&["daemon", "--dry-run"])).unwrap(),
            Command::Daemon { dry_run: true }
        );
    }

    #[test]
    fn parse_rejects_invalid_and_missing_flags() {
        for bad in [
            vec![],
            s(&["unknown"]),
            s(&["state", "--yaml"]),
            s(&["state", "--json", "--mermaid"]),
            s(&["status"]),
            s(&["status", "invalid"]),
            s(&["status", "working", "--reason"]),
            s(&["status", "working", "--msg"]),
            s(&["status", "working", "--msg", "not-numeric"]),
            s(&["status", "working", "--bogus"]),
            s(&["status", "working", "warn"]),
            s(&["reconcile", "--extra"]),
            s(&["verify", "extra"]),
            s(&["send"]),
            s(&["send", "--reply-to"]),
            s(&["send", "--reply-to", "not-numeric", "hi"]),
            s(&["send", "--react"]),
            s(&["send", "--react", "mood:unknown", "hi"]),
            s(&["send", "--stdin", "extra text"]),
            s(&["send", "--unknown", "hi"]),
            s(&["emojis", "delete"]),
            s(&["emojis", "list", "extra"]),
            s(&["typing-stop", "extra"]),
            s(&["history", "abc"]),
            s(&["history", "5", "10"]),
            s(&["react"]),
            s(&["react", "12345"]),
            s(&["react", "abc", "👌"]),
            s(&["react", "12345", "plain_ascii"]),
            s(&["react", "12345", "mood:unknown"]),
            s(&["topic", "--min-interval"]),
            s(&["topic", "--min-interval", "-5"]),
            s(&["topic", "--min-interval", "nan"]),
            s(&["topic", "--bogus"]),
            s(&["daemon", "--bogus"]),
            s(&["daemon", "extra"]),
        ] {
            assert!(
                parse_args(&bad).is_err(),
                "expected parse_args to reject {bad:?}"
            );
        }
    }

    #[test]
    fn strict_reply_lint_defaults_on_and_respects_opt_out() {
        // Unset / empty / truthy / unrecognized -> strict fail-closed (default ON)
        assert!(strict_reply_lint_enabled_from(None));
        assert!(strict_reply_lint_enabled_from(Some("")));
        assert!(strict_reply_lint_enabled_from(Some("1")));
        assert!(strict_reply_lint_enabled_from(Some("true")));
        assert!(strict_reply_lint_enabled_from(Some("yes")));
        assert!(strict_reply_lint_enabled_from(Some("  ON  ")));
        // Explicit opt-out -> warn-only
        assert!(!strict_reply_lint_enabled_from(Some("0")));
        assert!(!strict_reply_lint_enabled_from(Some("false")));
        assert!(!strict_reply_lint_enabled_from(Some("FALSE")));
        assert!(!strict_reply_lint_enabled_from(Some(" no ")));
    }

    #[test]
    fn reply_lint_hook_warns_and_blocks_in_strict_mode() {
        use std::fs;
        let dir = env::temp_dir().join(format!("pure-discord-lint-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fake_lint = dir.join("fake-reply-lint");
        fs::write(
            &fake_lint,
            "#!/bin/sh\ntext=$(cat)\ncase \"$text\" in\n  *trivial*)\n    echo '-:1:trivial_defer:stub'\n    exit 1\n    ;;\nesac\nexit 0\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_lint, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Absent linter -> visible warning; fail-closed in strict mode
        assert_eq!(
            evaluate_reply_lint(None, "trivial text", false),
            (Some("reply-lint binary missing".to_string()), false)
        );
        assert_eq!(
            evaluate_reply_lint(None, "trivial text", true),
            (Some("reply-lint binary missing".to_string()), true)
        );

        // Clean message -> no warning, no block
        assert_eq!(
            evaluate_reply_lint(Some(&fake_lint), "all checks green", true),
            (None, false)
        );

        // Warn-first default (strict=false) -> warning set, not blocked
        let (warn, blocked) = evaluate_reply_lint(Some(&fake_lint), "trivial defer", false);
        assert!(!blocked);
        assert_eq!(
            warn.as_deref(),
            Some("reply-lint: -:1:trivial_defer:stub")
        );

        // Strict mode (strict=true) -> warning set and blocked
        let (warn_s, blocked_s) = evaluate_reply_lint(Some(&fake_lint), "trivial defer", true);
        assert!(blocked_s);
        assert_eq!(
            warn_s.as_deref(),
            Some("reply-lint: -:1:trivial_defer:stub")
        );

        // JSON warning formatting
        let j = append_json_warning("{\"ok\":true,\"dry_run\":true}", warn.as_deref());
        assert_eq!(
            j,
            "{\"ok\":true,\"dry_run\":true,\"warning\":\"reply-lint: -:1:trivial_defer:stub\"}"
        );
        assert_eq!(
            append_json_warning("{\"ok\":true}", None),
            "{\"ok\":true}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reply_lint_spawn_err_and_embedded_gate_fail_closed() {
        let missing_exe = Path::new("/nonexistent/pure-reply-lint-missing");
        let (err_warn, err_blocked) = evaluate_reply_lint(Some(missing_exe), "clean", true);
        assert!(err_blocked, "spawn error must fail closed in strict mode");
        assert!(err_warn.unwrap_or_default().contains("reply-lint error:"));

        let (err_warn_ns, err_blocked_ns) = evaluate_reply_lint(Some(missing_exe), "clean", false);
        assert!(!err_blocked_ns);
        assert!(err_warn_ns.is_some());

        // Embedded gate blocks style/SC/fullwidth violations unconditionally.
        let (w_bad, b_bad) =
            evaluate_embedded_reply_lint_with_banned("進度１００％完成。\n", Ok(vec![]));
        assert!(b_bad);
        assert!(w_bad.unwrap_or_default().contains("absolute:100%"));

        // Embedded gate blocks malformed banned-terms config (fail-closed).
        let (w_cfg, b_cfg) =
            evaluate_embedded_reply_lint_with_banned("clean message\n", Err("bad json".to_string()));
        assert!(b_cfg);
        assert!(w_cfg.unwrap_or_default().contains("reply-lint config error:"));

        // Embedded gate allows clean message.
        let (w_ok, b_ok) =
            evaluate_embedded_reply_lint_with_banned("Root cause verified via tests.\n", Ok(vec![]));
        assert!(!b_ok);
        assert!(w_ok.is_none());

        // Embedded default loader ignores PURE_BANNED_TERMS_FILE pointing at a broken/missing path.
        unsafe {
            env::set_var("PURE_BANNED_TERMS_FILE", "/nonexistent/override-banned-terms.json");
        }
        let default_res = pure_reply_lint::load_default_banned_terms_checked();
        unsafe {
            env::remove_var("PURE_BANNED_TERMS_FILE");
        }
        assert!(
            default_res.is_ok(),
            "load_default_banned_terms_checked must ignore PURE_BANNED_TERMS_FILE: {default_res:?}"
        );
    }

    #[test]
    fn send_auto_react_policy_and_json_outcome() {
        // Positive: interactive reply without --react auto-picks non-cyclic mood:ack.
        assert_eq!(
            resolve_send_react_tokens(Some("12345"), &[], false, false),
            vec!["mood:ack".to_string()]
        );
        // Explicit --react wins.
        assert_eq!(
            resolve_send_react_tokens(Some("12345"), &["🫡".to_string()], false, false),
            vec!["🫡".to_string()]
        );
        // Negative: --no-settle alerts, broadcasts, and explicit --no-react emit no reaction.
        assert!(resolve_send_react_tokens(Some("12345"), &[], true, false).is_empty());
        assert!(resolve_send_react_tokens(None, &[], false, false).is_empty());
        assert!(resolve_send_react_tokens(Some("12345"), &[], false, true).is_empty());

        // JSON outcome formatting (success, failure, omitted)
        assert_eq!(
            append_json_react_outcome("{\"ok\":true}", Some(true), &["👌".to_string()], None),
            "{\"ok\":true,\"react_ok\":true,\"react_emojis\":[\"👌\"]}"
        );
        assert_eq!(
            append_json_react_outcome("{\"ok\":true}", Some(false), &[], Some("http 429")),
            "{\"ok\":true,\"react_ok\":false,\"react_error\":\"http 429\"}"
        );
        assert_eq!(
            append_json_react_outcome("{\"ok\":true}", None, &[], None),
            "{\"ok\":true}"
        );
    }
}
