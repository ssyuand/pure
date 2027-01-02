//! CLI entry point for `pure-adr`: schema-first ADR subsystem of the Symptom Map.
//!
//! Exit codes:
//! - `0`: pass / success
//! - `1`: validation check or drift guard failure
//! - `2`: invalid CLI arguments or schema validation rejection on `new`

use pure_adr::schema::{AdrRecord, RejectedAlternative, SCHEMA_VERSION, SymptomEntry};
use pure_adr::{run_selftest, search, storage};
use pure_common::json::push_json_str;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "usage:\n  \
         pure-adr init [--repo R] [--json]\n  \
         pure-adr new --repo R --slug S --title T --date YYYY-MM-DD --owner O \\\n    \
           --context C --decision DEC --tradeoff TW --effect EFF --rollback RB \\\n    \
           --alt \"OPT::WHY\" [--alt ...] --caveat CAV [--caveat ...] \\\n    \
           --enforced-by ENF [--enforced-by ...] --evidence EV [--evidence ...] \\\n    \
           [--symptom \"ID::SUMMARY[::REF]\" ...] [--path REL_PREFIX ...] \\\n    \
           [--proactive] [--status accepted|proposed|superseded|deprecated] \\\n    \
           [--supersedes ADR-XXXX] [--superseded-by ADR-XXXX] [--json]\n  \
         pure-adr render [--repo R] [--check] [--json]\n  \
         pure-adr check [--repo R] [--symptom-map PATH] [--alert-map PATH] [--allow-empty] [--json]\n  \
         pure-adr lookup <query> [--repo R] [--symptom-map PATH] [--alert-map PATH] [--top N] [--json]\n  \
         pure-adr context [--repo R] [--path FILE ...] [--alert-key KEY ...] [--symptom-map PATH] [--alert-map PATH] [--top N] [--json]\n  \
         pure-adr --selftest"
    );
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn json_err(msg: &str) -> String {
    let mut out = String::from("{\"ok\":false,\"error\":");
    push_json_str(&mut out, msg);
    out.push('}');
    out
}

fn json_errs(errs: &[String]) -> String {
    let mut out = String::from("{\"ok\":false,\"errors\":[");
    for (i, e) in errs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, e);
    }
    out.push_str("]}");
    out
}

fn cmd_init(args: &[String]) -> ExitCode {
    let mut repo = PathBuf::from(".");
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => match next_val(args, &mut i, "--repo") {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("ERROR: unknown argument for init: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match storage::init_repo(&repo) {
        Ok((dir, created)) => {
            if as_json {
                let mut out = String::from("{\"ok\":true,\"adr_dir\":");
                push_json_str(&mut out, &dir.display().to_string());
                out.push_str(&format!(",\"index_created\":{created}}}"));
                println!("{out}");
            } else {
                println!(
                    "ADR_INIT_OK dir={} index_created={created}",
                    dir.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if as_json {
                println!("{}", json_err(&e));
            } else {
                eprintln!("ADR_INIT_FAIL: {e}");
            }
            ExitCode::from(1)
        }
    }
}

fn parse_alt_arg(raw: &str) -> Result<RejectedAlternative, String> {
    let Some((opt, why)) = raw.split_once("::") else {
        return Err(format!(
            "--alt must have format 'OPTION::WHY_REJECTED', got '{raw}'"
        ));
    };
    Ok(RejectedAlternative {
        option: opt.trim().to_string(),
        why_rejected: why.trim().to_string(),
    })
}

fn parse_symptom_arg(raw: &str) -> Result<SymptomEntry, String> {
    let Some((id_part, rest)) = raw.split_once("::") else {
        return Err(format!(
            "--symptom must have format 'ID::SUMMARY' or 'ID::SUMMARY::REF', got '{raw}'"
        ));
    };
    let (summary, symptom_ref) = if let Some((sum_part, tail)) = rest.rsplit_once("::") {
        let t = tail.trim();
        if t.starts_with("alert:") || t.starts_with("symptom:") {
            (sum_part.trim().to_string(), Some(t.to_string()))
        } else if !sum_part.contains("::") {
            // Preserve unambiguous 3-segment form so unknown schemes still reach strict schema validation
            let sref = (!t.is_empty()).then(|| t.to_string());
            (sum_part.trim().to_string(), sref)
        } else {
            (rest.trim().to_string(), None)
        }
    } else {
        (rest.trim().to_string(), None)
    };
    Ok(SymptomEntry {
        id: id_part.trim().to_string(),
        summary,
        symptom_ref,
    })
}

fn cmd_new(args: &[String]) -> ExitCode {
    let mut repo = PathBuf::from(".");
    let mut slug = String::new();
    let mut title = String::new();
    let mut date = String::new();
    let mut owner = String::new();
    let mut status = "accepted".to_string();
    let mut proactive = false;
    let mut context = String::new();
    let mut decision = String::new();
    let mut tradeoff_why = String::new();
    let mut positive_effect = String::new();
    let mut rollback = String::new();
    let mut alts: Vec<RejectedAlternative> = Vec::new();
    let mut caveats: Vec<String> = Vec::new();
    let mut enforced_by: Vec<String> = Vec::new();
    let mut evidence: Vec<String> = Vec::new();
    let mut symptoms: Vec<SymptomEntry> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut supersedes: Option<String> = None;
    let mut superseded_by: Option<String> = None;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--repo" => match next_val(args, &mut i, flag) {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--slug" => match next_val(args, &mut i, flag) {
                Ok(v) => slug = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--title" => match next_val(args, &mut i, flag) {
                Ok(v) => title = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--date" => match next_val(args, &mut i, flag) {
                Ok(v) => date = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--owner" => match next_val(args, &mut i, flag) {
                Ok(v) => owner = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--status" => match next_val(args, &mut i, flag) {
                Ok(v) => status = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--context" => match next_val(args, &mut i, flag) {
                Ok(v) => context = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--decision" => match next_val(args, &mut i, flag) {
                Ok(v) => decision = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--tradeoff" | "--tradeoff-why" => match next_val(args, &mut i, flag) {
                Ok(v) => tradeoff_why = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--effect" | "--positive-effect" => match next_val(args, &mut i, flag) {
                Ok(v) => positive_effect = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--rollback" => match next_val(args, &mut i, flag) {
                Ok(v) => rollback = v.to_string(),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--alt" => match next_val(args, &mut i, flag).and_then(parse_alt_arg) {
                Ok(a) => alts.push(a),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--caveat" => match next_val(args, &mut i, flag) {
                Ok(v) => caveats.push(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--enforced-by" => match next_val(args, &mut i, flag) {
                Ok(v) => enforced_by.push(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--evidence" => match next_val(args, &mut i, flag) {
                Ok(v) => evidence.push(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--symptom" => match next_val(args, &mut i, flag).and_then(parse_symptom_arg) {
                Ok(s) => symptoms.push(s),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--path" => match next_val(args, &mut i, flag) {
                Ok(v) => paths.push(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--supersedes" => match next_val(args, &mut i, flag) {
                Ok(v) => supersedes = Some(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--superseded-by" => match next_val(args, &mut i, flag) {
                Ok(v) => superseded_by = Some(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--proactive" => proactive = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("ERROR: unknown argument for new: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let draft = AdrRecord {
        schema_version: SCHEMA_VERSION.to_string(),
        id: "ADR-0001".to_string(),
        slug,
        title,
        status,
        date,
        owner,
        symptoms,
        proactive,
        paths,
        context,
        decision,
        alternatives_rejected: alts,
        tradeoff_why,
        positive_effect,
        caveats,
        enforced_by,
        rollback,
        evidence,
        supersedes,
        superseded_by,
    };

    match storage::create_new_adr(&repo, draft) {
        Ok(created) => {
            let json_rel = format!("docs/adr/{}", created.canonical_filename());
            let md_rel = format!("docs/adr/{}", created.markdown_filename());
            if as_json {
                let mut out = String::from("{\"ok\":true,\"id\":");
                push_json_str(&mut out, &created.id);
                out.push_str(",\"slug\":");
                push_json_str(&mut out, &created.slug);
                out.push_str(",\"json_path\":");
                push_json_str(&mut out, &json_rel);
                out.push_str(",\"markdown_path\":");
                push_json_str(&mut out, &md_rel);
                out.push_str(",\"index_path\":\"docs/adr/INDEX.md\"}");
                println!("{out}");
            } else {
                println!(
                    "ADR_NEW_OK id={} json={} md={} index=docs/adr/INDEX.md",
                    created.id, json_rel, md_rel
                );
            }
            ExitCode::SUCCESS
        }
        Err(errs) => {
            if as_json {
                println!("{}", json_errs(&errs));
            } else {
                for e in &errs {
                    eprintln!("ADR_NEW_FAIL: {e}");
                }
            }
            ExitCode::from(2)
        }
    }
}

fn cmd_render(args: &[String]) -> ExitCode {
    let mut repo = PathBuf::from(".");
    let mut check_only = false;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => match next_val(args, &mut i, "--repo") {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--check" => check_only = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("ERROR: unknown argument for render: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match storage::render_repo(&repo, check_only) {
        Ok(rep) => {
            let ok = !check_only || rep.drifted_files.is_empty();
            if as_json {
                let mut out = format!(
                    "{{\"ok\":{ok},\"adrs\":{},\"updated\":[",
                    rep.total_adrs
                );
                for (idx, f) in rep.updated_files.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    push_json_str(&mut out, f);
                }
                out.push_str("],\"drifted\":[");
                for (idx, f) in rep.drifted_files.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    push_json_str(&mut out, f);
                }
                out.push_str("]}");
                println!("{out}");
            } else if ok {
                println!(
                    "ADR_RENDER_OK adrs={} updated={} drifted=0",
                    rep.total_adrs,
                    rep.updated_files.len()
                );
            } else {
                eprintln!(
                    "ADR_RENDER_DRIFT adrs={} drifted={}",
                    rep.total_adrs,
                    rep.drifted_files.join(",")
                );
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(errs) => {
            if as_json {
                println!("{}", json_errs(&errs));
            } else {
                for e in &errs {
                    eprintln!("ADR_RENDER_FAIL: {e}");
                }
            }
            ExitCode::from(1)
        }
    }
}

fn cmd_check(args: &[String]) -> ExitCode {
    let mut repo = PathBuf::from(".");
    let mut symptom_map: Option<PathBuf> = None;
    let mut alert_map: Option<PathBuf> = None;
    let mut allow_empty = false;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--repo" => match next_val(args, &mut i, flag) {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--symptom-map" => match next_val(args, &mut i, flag) {
                Ok(v) => symptom_map = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--alert-map" => match next_val(args, &mut i, flag) {
                Ok(v) => alert_map = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--allow-empty" => allow_empty = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("ERROR: unknown argument for check: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let rep = storage::check_repo(
        &repo,
        symptom_map.as_deref(),
        alert_map.as_deref(),
        allow_empty,
    );
    if as_json {
        let mut out = format!(
            "{{\"ok\":{},\"adrs\":{},\"linked_symptoms\":{},\"matched_symptom_map_rows\":{},\"matched_alert_keys\":{},\"errors\":[",
            rep.ok,
            rep.adr_count,
            rep.linked_symptoms,
            rep.matched_symptom_map_rows,
            rep.matched_alert_keys
        );
        for (idx, e) in rep.errors.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, e);
        }
        out.push_str("]}");
        println!("{out}");
    } else if rep.ok {
        println!(
            "ADR_CHECK_OK adrs={} symptoms={} symptom_map_matches={} alert_matches={} errors=0",
            rep.adr_count,
            rep.linked_symptoms,
            rep.matched_symptom_map_rows,
            rep.matched_alert_keys
        );
    } else {
        for e in &rep.errors {
            eprintln!("ADR_CHECK_FAIL: {e}");
        }
        eprintln!(
            "ADR_CHECK_FAIL adrs={} errors={}",
            rep.adr_count,
            rep.errors.len()
        );
    }

    if rep.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_lookup(args: &[String]) -> ExitCode {
    let mut repo = PathBuf::from(".");
    let mut symptom_map: Option<PathBuf> = None;
    let mut alert_map: Option<PathBuf> = None;
    let mut top = 5usize;
    let mut as_json = false;
    let mut query_parts: Vec<String> = Vec::new();

    let mut end_of_opts = false;
    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        if end_of_opts {
            query_parts.push(flag.to_string());
            i += 1;
            continue;
        }
        match flag {
            "--" => end_of_opts = true,
            "--repo" => match next_val(args, &mut i, flag) {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--symptom-map" => match next_val(args, &mut i, flag) {
                Ok(v) => symptom_map = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--alert-map" => match next_val(args, &mut i, flag) {
                Ok(v) => alert_map = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--top" => match next_val(args, &mut i, flag).and_then(|v| {
                v.parse::<usize>()
                    .map_err(|_| format!("invalid --top integer: {v}"))
            }) {
                Ok(n) if n >= 1 => top = n,
                Ok(_) => {
                    eprintln!("ERROR: --top must be >= 1");
                    return ExitCode::from(2);
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            s if s.starts_with('-') => {
                eprintln!("ERROR: unknown flag for lookup: {s}");
                return ExitCode::from(2);
            }
            pos => query_parts.push(pos.to_string()),
        }
        i += 1;
    }

    let query = query_parts.join(" ");
    if query.trim().is_empty() {
        eprintln!("ERROR: lookup requires <query>");
        return ExitCode::from(2);
    }

    match search::lookup_repo(
        Path::new(&repo),
        &query,
        symptom_map.as_deref(),
        alert_map.as_deref(),
        top,
    ) {
        Ok(res) => {
            if as_json {
                println!("{}", res.to_json());
            } else {
                for w in &res.warnings {
                    eprintln!("WARN: {w}");
                }
                print!("{}", res.format_text());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if as_json {
                println!("{}", json_err(&e));
            } else {
                eprintln!("ADR_LOOKUP_FAIL: {e}");
            }
            ExitCode::from(1)
        }
    }
}

fn cmd_context(args: &[String]) -> ExitCode {
    let mut repo = PathBuf::from(".");
    let mut paths: Vec<String> = Vec::new();
    let mut alert_keys: Vec<String> = Vec::new();
    let mut symptom_map: Option<PathBuf> = None;
    let mut alert_map: Option<PathBuf> = None;
    let mut top = 5usize;
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--repo" => match next_val(args, &mut i, flag) {
                Ok(v) => repo = PathBuf::from(v),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--path" => match next_val(args, &mut i, flag) {
                Ok(v) => paths.push(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--alert-key" => match next_val(args, &mut i, flag) {
                Ok(v) => alert_keys.push(v.to_string()),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--symptom-map" => match next_val(args, &mut i, flag) {
                Ok(v) => symptom_map = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--alert-map" => match next_val(args, &mut i, flag) {
                Ok(v) => alert_map = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--top" => match next_val(args, &mut i, flag).and_then(|v| {
                v.parse::<usize>()
                    .map_err(|_| format!("invalid --top integer: {v}"))
            }) {
                Ok(n) if n >= 1 => top = n,
                Ok(_) => {
                    eprintln!("ERROR: --top must be >= 1");
                    return ExitCode::from(2);
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::from(2);
                }
            },
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("ERROR: unknown argument for context: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if paths.is_empty() && alert_keys.is_empty() {
        eprintln!("ERROR: context requires at least one --path or --alert-key");
        return ExitCode::from(2);
    }

    match search::context_repo(
        Path::new(&repo),
        &paths,
        &alert_keys,
        symptom_map.as_deref(),
        alert_map.as_deref(),
        top,
    ) {
        Ok(res) => {
            if as_json {
                println!("{}", res.to_json());
            } else {
                for w in &res.warnings {
                    eprintln!("WARN: {w}");
                }
                let txt = res.format_text();
                if !txt.is_empty() {
                    print!("{txt}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if as_json {
                println!("{}", json_err(&e));
            } else {
                eprintln!("ADR_CONTEXT_FAIL: {e}");
            }
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "--selftest" => match run_selftest() {
            Ok(msg) => {
                println!("{msg}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("PURE_ADR_SELFTEST_FAIL: {e}");
                ExitCode::from(1)
            }
        },
        "init" => cmd_init(&args[1..]),
        "new" => cmd_new(&args[1..]),
        "render" => cmd_render(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "lookup" => cmd_lookup(&args[1..]),
        "context" => cmd_context(&args[1..]),
        other => {
            eprintln!("ERROR: unknown subcommand: {other}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
