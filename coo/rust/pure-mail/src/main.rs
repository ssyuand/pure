use pure_mail::{
    MailRecord, cmd_ack, cmd_inbox, cmd_list, cmd_prune, cmd_send, cmd_thread, get_base_dir,
    json::push_json_str, run_selftest,
};
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n  \
         project-mail --selftest\n  \
         project-mail send <TO> [BODY] [--from SENDER] [--reply-to MSG_ID] [--stdin] [--json]\n  \
         project-mail inbox <PROJECT> [--all] [--json]\n  \
         project-mail thread <PROJECT> <THREAD_ID> [--json]\n  \
         project-mail ack <PROJECT> <MSG_ID>\n  \
         project-mail list [--json]\n  \
         project-mail prune [--days N] [--project SLUG] [--dry-run] [--json]"
    );
}

fn records_to_json_array(records: &[MailRecord]) -> String {
    if records.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::from("[\n");
    for (i, r) in records.iter().enumerate() {
        if i > 0 {
            out.push_str(",\n");
        }
        out.push_str(&r.to_json_pretty());
    }
    out.push_str("\n]");
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    if args[0] == "--selftest" {
        return ExitCode::from(run_selftest() as u8);
    }
    if args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let base_dir = get_base_dir();
    let sub = args[0].as_str();
    let rest = &args[1..];

    let result: Result<(), String> = (|| match sub {
        "send" => {
            let mut sender: Option<String> = None;
            let mut reply_to: Option<String> = None;
            let mut use_stdin = false;
            let mut as_json = false;
            let mut positional = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--from" => {
                        let Some(v) = rest.get(i + 1) else {
                            return Err("--from requires a value".to_string());
                        };
                        sender = Some(v.clone());
                        i += 2;
                    }
                    s if s.starts_with("--from=") => {
                        sender = Some(s["--from=".len()..].to_string());
                        i += 1;
                    }
                    "--reply-to" => {
                        let Some(v) = rest.get(i + 1) else {
                            return Err("--reply-to requires a value".to_string());
                        };
                        reply_to = Some(v.clone());
                        i += 2;
                    }
                    s if s.starts_with("--reply-to=") => {
                        reply_to = Some(s["--reply-to=".len()..].to_string());
                        i += 1;
                    }
                    "--stdin" => {
                        use_stdin = true;
                        i += 1;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    s if s.starts_with('-') => {
                        return Err(format!("unknown send flag '{s}'"));
                    }
                    _ => {
                        positional.push(rest[i].clone());
                        i += 1;
                    }
                }
            }
            let Some(to) = positional.first() else {
                return Err("send requires <TO>".to_string());
            };
            let body = if use_stdin {
                if positional.len() > 1 {
                    return Err("pass either positional body or --stdin, not both".to_string());
                }
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed reading stdin: {e}"))?;
                buf
            } else {
                let Some(b) = positional.get(1) else {
                    return Err("message body required (pass positional arg or --stdin)".to_string());
                };
                if positional.len() > 2 {
                    return Err("too many positional arguments for send".to_string());
                }
                b.clone()
            };
            let rec = cmd_send(&base_dir, to, &body, sender.as_deref(), reply_to.as_deref())?;
            if as_json {
                println!("{}", rec.to_json_pretty());
            } else {
                let suffix = match &rec.reply_to {
                    Some(rt) => format!(" reply_to={rt}"),
                    None => String::new(),
                };
                println!(
                    "sent {} to={} from={} thread={}{}",
                    rec.id,
                    rec.to,
                    rec.from,
                    rec.effective_thread_id(),
                    suffix
                );
            }
            Ok(())
        }
        "inbox" => {
            let mut show_all = false;
            let mut as_json = false;
            let mut positional = Vec::new();
            for a in rest {
                match a.as_str() {
                    "--all" => show_all = true,
                    "--json" => as_json = true,
                    s if s.starts_with('-') => return Err(format!("unknown inbox flag '{s}'")),
                    _ => positional.push(a.clone()),
                }
            }
            let [project] = positional.as_slice() else {
                return Err("inbox requires <PROJECT>".to_string());
            };
            let records = cmd_inbox(&base_dir, project, show_all)?;
            if as_json {
                println!("{}", records_to_json_array(&records));
            } else {
                for rec in &records {
                    println!("{}", rec.format_plain());
                }
            }
            Ok(())
        }
        "thread" => {
            let mut as_json = false;
            let mut positional = Vec::new();
            for a in rest {
                match a.as_str() {
                    "--json" => as_json = true,
                    s if s.starts_with('-') => return Err(format!("unknown thread flag '{s}'")),
                    _ => positional.push(a.clone()),
                }
            }
            let [project, thread_id] = positional.as_slice() else {
                return Err("thread requires <PROJECT> <THREAD_ID>".to_string());
            };
            let records = cmd_thread(&base_dir, project, thread_id)?;
            if as_json {
                println!("{}", records_to_json_array(&records));
            } else {
                for rec in &records {
                    println!("{}", rec.format_plain());
                }
            }
            Ok(())
        }
        "ack" => {
            let [project, msg_id] = rest else {
                return Err("ack requires <PROJECT> <MSG_ID>".to_string());
            };
            let (rec, changed) = cmd_ack(&base_dir, project, msg_id)?;
            let verb = if changed { "acked" } else { "already_read" };
            println!("{verb} {} project={project}", rec.id);
            Ok(())
        }
        "list" => {
            let mut as_json = false;
            for a in rest {
                match a.as_str() {
                    "--json" => as_json = true,
                    s => return Err(format!("unknown list flag '{s}'")),
                }
            }
            let rows = cmd_list(&base_dir)?;
            if as_json {
                if rows.is_empty() {
                    println!("[]");
                } else {
                    let mut out = String::from("[\n");
                    for (i, r) in rows.iter().enumerate() {
                        if i > 0 {
                            out.push_str(",\n");
                        }
                        out.push_str("  {\n    \"project\": ");
                        push_json_str(&mut out, &r.project);
                        out.push_str(&format!(",\n    \"unread\": {},\n    \"total\": {}\n  }}", r.unread, r.total));
                    }
                    out.push_str("\n]");
                    println!("{out}");
                }
            } else {
                for r in &rows {
                    println!("{}\tunread={}\ttotal={}", r.project, r.unread, r.total);
                }
            }
            Ok(())
        }
        "prune" => {
            let mut days: i64 = 14;
            let mut project: Option<String> = None;
            let mut dry_run = false;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--days" => {
                        let Some(v) = rest.get(i + 1) else {
                            return Err("--days requires an integer".to_string());
                        };
                        days = v
                            .parse::<i64>()
                            .map_err(|_| format!("invalid --days '{v}'"))?;
                        i += 2;
                    }
                    s if s.starts_with("--days=") => {
                        let v = &s["--days=".len()..];
                        days = v
                            .parse::<i64>()
                            .map_err(|_| format!("invalid --days '{v}'"))?;
                        i += 1;
                    }
                    "--project" => {
                        let Some(v) = rest.get(i + 1) else {
                            return Err("--project requires a slug".to_string());
                        };
                        project = Some(v.clone());
                        i += 2;
                    }
                    s if s.starts_with("--project=") => {
                        project = Some(s["--project=".len()..].to_string());
                        i += 1;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    s => return Err(format!("unknown prune flag '{s}'")),
                }
            }
            let res = cmd_prune(&base_dir, days, project.as_deref(), dry_run, None)?;
            if as_json {
                let mut out = format!(
                    "{{\n  \"dry_run\": {},\n  \"days\": {},\n  \"total_pruned\": {},\n  \"total_kept\": {},\n  \"projects\": [",
                    res.dry_run, res.days, res.total_pruned, res.total_kept
                );
                if !res.projects.is_empty() {
                    out.push('\n');
                    for (idx, r) in res.projects.iter().enumerate() {
                        if idx > 0 {
                            out.push_str(",\n");
                        }
                        out.push_str("    {\"project\": ");
                        push_json_str(&mut out, &r.project);
                        out.push_str(&format!(", \"pruned\": {}, \"kept\": {}}}", r.pruned, r.kept));
                    }
                    out.push_str("\n  ");
                }
                out.push_str("]\n}");
                println!("{out}");
            } else {
                let prefix = if res.dry_run { "[dry-run] " } else { "" };
                for r in &res.projects {
                    println!("{prefix}{}\tpruned={}\tkept={}", r.project, r.pruned, r.kept);
                }
                println!(
                    "{prefix}total\tpruned={}\tkept={}\tdays={}",
                    res.total_pruned, res.total_kept, res.days
                );
            }
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    })();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
