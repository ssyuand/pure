use pure_reflect::json::{JsonValue, to_json_compact, to_json_pretty};
use pure_reflect::{
    DEDUP_WINDOW_S, DEFAULT_INSIGHTS_CAP, DEFAULT_MAX_PRUNE, DEFAULT_MIN_AGE_DAYS,
    DEFAULT_PROPOSALS_KEEP_APPLIED_DAYS, DEFAULT_PROPOSALS_KEEP_TRIAGED_DAYS, DEFAULT_RANK_TOP,
    DEFAULT_TARGET_RATIO, DEFAULT_WARN_RATIO, compact_proposals, default_agents_path,
    default_archive_path, default_chief_events_path, default_cursor_path, default_insights_path,
    default_proposals_archive_path, default_proposals_path, default_signals_path, digest_proposals,
    emit_signal, expand_tilde, get_status, is_valid_now_ts, process_signals, prune_insights,
    rank_insights, render_digest_markdown, rollback_proposal, run_selftest, triage_proposals,
};
use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

fn print_err_json(msg: &str) {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonValue::Bool(false));
    m.insert("error".to_string(), JsonValue::String(msg.to_string()));
    eprintln!("{}", to_json_compact(&JsonValue::Object(m)));
}

fn take_opt_value(args: &[String], i: &mut usize, key: &str) -> Result<Option<String>, String> {
    let tok = &args[*i];
    if tok == key {
        if *i + 1 >= args.len() {
            return Err(format!("missing value for {key}"));
        }
        *i += 2;
        return Ok(Some(args[*i - 1].clone()));
    }
    if let Some(rest) = tok.strip_prefix(key).and_then(|r| r.strip_prefix('=')) {
        *i += 1;
        return Ok(Some(rest.to_string()));
    }
    Ok(None)
}

fn print_usage() {
    eprintln!(
        "usage: pure-reflect [--selftest] <emit|process|rollback|prune|rank|status|digest|triage|compact-proposals> [options]"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_usage();
        std::process::exit(if args.is_empty() { 2 } else { 0 });
    }
    if args.len() == 1 && args[0] == "--selftest" {
        std::process::exit(run_selftest());
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "emit" => {
            let mut kind = String::new();
            let mut evidence_ref = String::new();
            let mut summary = String::new();
            let mut root_cause = String::new();
            let mut one_line_rule = String::new();
            let mut source = "agent".to_string();
            let mut target = "insights".to_string();
            let mut signals: PathBuf = default_signals_path();

            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!("usage: pure-reflect emit --kind K --evidence-ref R --summary S [--root-cause C] [--one-line-rule L] [--source SRC] [--target insights|agents_md|observe_only] [--signals P]");
                    return;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--kind")? { kind = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--evidence-ref")? { evidence_ref = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--summary")? { summary = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--root-cause")? { root_cause = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--one-line-rule")? { one_line_rule = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--source")? { source = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--target")? { target = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--signals")? { signals = expand_tilde(&v); return Ok(true); }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => {
                        print_err_json(&format!("unknown argument: {t}"));
                        std::process::exit(2);
                    }
                    Err(e) => {
                        print_err_json(&e);
                        std::process::exit(2);
                    }
                }
            }
            match emit_signal(
                &signals,
                &kind,
                &evidence_ref,
                &summary,
                &root_cause,
                &one_line_rule,
                &source,
                &target,
                None,
            ) {
                Ok(v) => println!("{}", to_json_compact(&v)),
                Err(e) => {
                    print_err_json(&e);
                    std::process::exit(2);
                }
            }
        }
        "process" => {
            let mut signals = default_signals_path();
            let mut cursor = default_cursor_path();
            let mut insights = default_insights_path();
            let mut proposals = default_proposals_path();
            let mut chief_events = default_chief_events_path();
            let mut cap = DEFAULT_INSIGHTS_CAP;
            let mut cooldown_s = 0.0f64;
            let mut epoch: Option<u64> = None;

            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!("usage: pure-reflect process [--signals P] [--cursor P] [--insights P] [--proposals P] [--chief-events P] [--cap N] [--cooldown-s S] [--epoch E]");
                    return;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--signals")? { signals = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--cursor")? { cursor = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--insights")? { insights = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--proposals")? { proposals = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--chief-events")? { chief_events = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--cap")? {
                        cap = v.parse::<usize>().map_err(|_| format!("invalid --cap: {v}"))?.max(1);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--cooldown-s")? {
                        cooldown_s = v.parse::<f64>().map_err(|_| format!("invalid --cooldown-s: {v}"))?.max(0.0);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--epoch")? {
                        epoch = Some(v.parse::<u64>().map_err(|_| format!("invalid --epoch: {v}"))?);
                        return Ok(true);
                    }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => { print_err_json(&format!("unknown argument: {t}")); std::process::exit(2); }
                    Err(e) => { print_err_json(&e); std::process::exit(2); }
                }
            }
            match process_signals(
                &signals,
                &cursor,
                &insights,
                &proposals,
                Some(&chief_events),
                cap,
                DEDUP_WINDOW_S,
                cooldown_s,
                epoch,
                None,
            ) {
                Ok(v) => {
                    if let Some(warn) = v
                        .as_object()
                        .and_then(|o| o.get("cap_warning"))
                        .and_then(JsonValue::as_str)
                    {
                        eprintln!("{warn}");
                    }
                    println!("{}", to_json_compact(&v));
                }
                Err(e) => {
                    print_err_json(&e);
                    std::process::exit(1);
                }
            }
        }
        "rollback" => {
            let mut id = String::new();
            let mut force = false;
            let mut insights = default_insights_path();
            let mut proposals = default_proposals_path();
            let mut archive = default_archive_path();
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!("usage: pure-reflect rollback <id> [--force] [--insights P] [--proposals P] [--archive P]");
                    return;
                }
                if t == "--force" {
                    force = true;
                    i += 1;
                    continue;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--insights")? { insights = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--proposals")? { proposals = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--archive")? { archive = expand_tilde(&v); return Ok(true); }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) if !t.starts_with('-') && id.is_empty() => {
                        id = t.clone();
                        i += 1;
                    }
                    Ok(false) => { print_err_json(&format!("unknown argument: {t}")); std::process::exit(2); }
                    Err(e) => { print_err_json(&e); std::process::exit(2); }
                }
            }
            let (ok, val) = rollback_proposal(&id, &insights, &proposals, &archive, force, None);
            if ok {
                println!("{}", to_json_compact(&val));
            } else {
                eprintln!("{}", to_json_compact(&val));
                std::process::exit(2);
            }
        }
        "prune" => {
            let mut apply = false;
            let mut cap = DEFAULT_INSIGHTS_CAP;
            let mut warn_ratio = DEFAULT_WARN_RATIO;
            let mut target_ratio = DEFAULT_TARGET_RATIO;
            let mut min_age_days = DEFAULT_MIN_AGE_DAYS;
            let mut max_prune = DEFAULT_MAX_PRUNE;
            let mut graduate_id = String::new();
            let mut guard_ref = String::new();
            let mut agents = default_agents_path();
            let mut insights = default_insights_path();
            let mut archive = default_archive_path();
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!("usage: pure-reflect prune [--dry-run|--apply] [--cap N] [--warn-ratio R] [--target-ratio R] [--min-age-days D] [--max-prune N] [--graduate ID] [--guard-ref PATH] [--agents P] [--insights P] [--archive P]");
                    return;
                }
                if t == "--dry-run" { apply = false; i += 1; continue; }
                if t == "--apply" { apply = true; i += 1; continue; }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--cap")? {
                        cap = v.parse::<usize>().map_err(|_| format!("invalid --cap: {v}"))?.max(1); return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--warn-ratio")? {
                        warn_ratio = v.parse::<f64>().map_err(|_| format!("invalid --warn-ratio: {v}"))?; return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--target-ratio")? {
                        target_ratio = v.parse::<f64>().map_err(|_| format!("invalid --target-ratio: {v}"))?; return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--min-age-days")? {
                        min_age_days = v.parse::<i64>().map_err(|_| format!("invalid --min-age-days: {v}"))?.max(0); return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--max-prune")? {
                        max_prune = v.parse::<usize>().map_err(|_| format!("invalid --max-prune: {v}"))?; return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--graduate")? { graduate_id = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--guard-ref")? { guard_ref = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--agents")? { agents = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--insights")? { insights = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--archive")? { archive = expand_tilde(&v); return Ok(true); }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => { print_err_json(&format!("unknown argument: {t}")); std::process::exit(2); }
                    Err(e) => { print_err_json(&e); std::process::exit(2); }
                }
            }
            let (ok, val) = prune_insights(
                &insights,
                &agents,
                &archive,
                apply,
                cap,
                warn_ratio,
                target_ratio,
                min_age_days,
                max_prune,
                &graduate_id,
                &guard_ref,
                None,
            );
            if ok {
                println!("{}", to_json_pretty(&val));
            } else {
                eprintln!("{}", to_json_pretty(&val));
                std::process::exit(2);
            }
        }
        "rank" => {
            let mut query = String::new();
            let mut top = DEFAULT_RANK_TOP;
            let mut insights = default_insights_path();
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!("usage: pure-reflect rank --query Q [--top N] [--insights P]");
                    return;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--query")? { query = v; return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--top")? {
                        top = v.parse::<usize>().map_err(|_| format!("invalid --top: {v}"))?.max(1); return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--insights")? { insights = expand_tilde(&v); return Ok(true); }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => { print_err_json(&format!("unknown argument: {t}")); std::process::exit(2); }
                    Err(e) => { print_err_json(&e); std::process::exit(2); }
                }
            }
            if query.is_empty() {
                print_err_json("--query is required");
                std::process::exit(2);
            }
            let val = rank_insights(&insights, &query, top);
            println!("{}", to_json_pretty(&val));
        }
        "status" => {
            let mut signals = default_signals_path();
            let mut cursor = default_cursor_path();
            let mut insights = default_insights_path();
            let mut proposals = default_proposals_path();
            let mut cap = DEFAULT_INSIGHTS_CAP;
            let mut warn_ratio = DEFAULT_WARN_RATIO;
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!("usage: pure-reflect status [--signals P] [--cursor P] [--insights P] [--proposals P] [--cap N] [--warn-ratio R]");
                    return;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--signals")? { signals = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--cursor")? { cursor = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--insights")? { insights = expand_tilde(&v); return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--proposals")? { proposals = expand_tilde(&v); return Ok(true); }
                    if take_opt_value(rest, &mut i, "--chief-events")?.is_some() { return Ok(true); }
                    if let Some(v) = take_opt_value(rest, &mut i, "--cap")? {
                        cap = v.parse::<usize>().map_err(|_| format!("invalid --cap: {v}"))?.max(1); return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--warn-ratio")? {
                        warn_ratio = v.parse::<f64>().map_err(|_| format!("invalid --warn-ratio: {v}"))?; return Ok(true);
                    }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => { print_err_json(&format!("unknown argument: {t}")); std::process::exit(2); }
                    Err(e) => { print_err_json(&e); std::process::exit(2); }
                }
            }
            let val = get_status(&signals, &cursor, &insights, &proposals, cap, warn_ratio);
            println!("{}", to_json_pretty(&val));
        }
        "digest" => {
            let mut proposals = default_proposals_path();
            let mut status_filter = "pending".to_string();
            let mut format = "json".to_string();
            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!(
                        "usage: pure-reflect digest [--proposals P] [--status pending|all|<status>] [--format json|md]"
                    );
                    return;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--proposals")? {
                        proposals = expand_tilde(&v);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--status")? {
                        status_filter = v;
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--format")? {
                        format = v;
                        return Ok(true);
                    }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => {
                        print_err_json(&format!("unknown argument: {t}"));
                        std::process::exit(2);
                    }
                    Err(e) => {
                        print_err_json(&e);
                        std::process::exit(2);
                    }
                }
            }
            let fmt_clean = format.trim();
            if fmt_clean != "json" && fmt_clean != "md" {
                print_err_json(&format!(
                    "invalid --format: {fmt_clean:?} (expected json or md)"
                ));
                std::process::exit(2);
            }
            match digest_proposals(&proposals, &status_filter) {
                Ok(val) => {
                    if fmt_clean == "md" {
                        print!("{}", render_digest_markdown(&val));
                    } else {
                        println!("{}", to_json_pretty(&val));
                    }
                }
                Err(e) => {
                    print_err_json(&e);
                    std::process::exit(2);
                }
            }
        }
        "triage" => {
            let mut fingerprint = String::new();
            let mut cluster = String::new();
            let mut action = String::new();
            let mut reason = String::new();
            let mut guard_ref = String::new();
            let mut proposals = default_proposals_path();
            let mut insights = default_insights_path();
            let mut cap = DEFAULT_INSIGHTS_CAP;
            let mut now_opt: Option<f64> = None;

            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!(
                        "usage: pure-reflect triage (<fingerprint> | --cluster KEY) --action <dismiss|graduate|promote|defer> [--reason TEXT] [--guard-ref REF] [--proposals P] [--insights P] [--cap N] [--now-ts TS]"
                    );
                    return;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--cluster")? {
                        cluster = v;
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--action")? {
                        action = v;
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--reason")? {
                        reason = v;
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--guard-ref")? {
                        guard_ref = v;
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--proposals")? {
                        proposals = expand_tilde(&v);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--insights")? {
                        insights = expand_tilde(&v);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--cap")? {
                        cap = v
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --cap: {v}"))?
                            .max(1);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--now-ts")? {
                        let parsed_ts = v
                            .parse::<f64>()
                            .map_err(|_| format!("invalid --now-ts: {v}"))?;
                        if !is_valid_now_ts(parsed_ts) {
                            return Err(format!(
                                "invalid --now-ts: {v} (must be finite and in 0..=253402300799)"
                            ));
                        }
                        now_opt = Some(parsed_ts);
                        return Ok(true);
                    }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) if !t.starts_with('-') && fingerprint.is_empty() => {
                        fingerprint = t.clone();
                        i += 1;
                    }
                    Ok(false) => {
                        print_err_json(&format!("unknown argument: {t}"));
                        std::process::exit(2);
                    }
                    Err(e) => {
                        print_err_json(&e);
                        std::process::exit(2);
                    }
                }
            }
            let fp_arg = if fingerprint.is_empty() {
                None
            } else {
                Some(fingerprint.as_str())
            };
            let cl_arg = if cluster.is_empty() {
                None
            } else {
                Some(cluster.as_str())
            };
            let (ok, val) = triage_proposals(
                &proposals,
                &insights,
                fp_arg,
                cl_arg,
                &action,
                &reason,
                &guard_ref,
                cap,
                now_opt,
            );
            if ok {
                println!("{}", to_json_pretty(&val));
            } else {
                eprintln!("{}", to_json_compact(&val));
                std::process::exit(2);
            }
        }
        "compact-proposals" => {
            let mut apply = false;
            let mut keep_applied_days = DEFAULT_PROPOSALS_KEEP_APPLIED_DAYS;
            let mut keep_triaged_days = DEFAULT_PROPOSALS_KEEP_TRIAGED_DAYS;
            let mut proposals = default_proposals_path();
            let mut archive = default_proposals_archive_path();
            let mut now_opt: Option<f64> = None;

            let mut i = 0;
            while i < rest.len() {
                let t = &rest[i];
                if t == "-h" || t == "--help" {
                    eprintln!(
                        "usage: pure-reflect compact-proposals [--dry-run|--apply] [--keep-applied-days D] [--keep-triaged-days D] [--proposals P] [--archive P] [--now-ts TS]"
                    );
                    return;
                }
                if t == "--dry-run" {
                    apply = false;
                    i += 1;
                    continue;
                }
                if t == "--apply" {
                    apply = true;
                    i += 1;
                    continue;
                }
                let parsed = (|| -> Result<bool, String> {
                    if let Some(v) = take_opt_value(rest, &mut i, "--keep-applied-days")? {
                        keep_applied_days = v
                            .parse::<i64>()
                            .map_err(|_| format!("invalid --keep-applied-days: {v}"))?;
                        if keep_applied_days < 0 {
                            return Err(format!("invalid --keep-applied-days: {v} (must be >= 0)"));
                        }
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--keep-triaged-days")? {
                        keep_triaged_days = v
                            .parse::<i64>()
                            .map_err(|_| format!("invalid --keep-triaged-days: {v}"))?;
                        if keep_triaged_days < 0 {
                            return Err(format!("invalid --keep-triaged-days: {v} (must be >= 0)"));
                        }
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--proposals")? {
                        proposals = expand_tilde(&v);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--archive")? {
                        archive = expand_tilde(&v);
                        return Ok(true);
                    }
                    if let Some(v) = take_opt_value(rest, &mut i, "--now-ts")? {
                        let parsed_ts = v
                            .parse::<f64>()
                            .map_err(|_| format!("invalid --now-ts: {v}"))?;
                        if !is_valid_now_ts(parsed_ts) {
                            return Err(format!(
                                "invalid --now-ts: {v} (must be finite and in 0..=253402300799)"
                            ));
                        }
                        now_opt = Some(parsed_ts);
                        return Ok(true);
                    }
                    Ok(false)
                })();
                match parsed {
                    Ok(true) => {}
                    Ok(false) => {
                        print_err_json(&format!("unknown argument: {t}"));
                        std::process::exit(2);
                    }
                    Err(e) => {
                        print_err_json(&e);
                        std::process::exit(2);
                    }
                }
            }
            let (ok, val) = compact_proposals(
                &proposals,
                &archive,
                apply,
                keep_applied_days,
                keep_triaged_days,
                now_opt,
            );
            if ok {
                println!("{}", to_json_pretty(&val));
            } else {
                eprintln!("{}", to_json_compact(&val));
                std::process::exit(2);
            }
        }
        other => {
            print_err_json(&format!("unknown subcommand: {other}"));
            std::process::exit(2);
        }
    }
}
