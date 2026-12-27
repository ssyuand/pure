//! Native Rust interactive workspace hub (`--workspace`) and live preview (`--live-board`).

use crate::assistant::{agy_boot_cmd, cmd_init_projects, cmd_memory};
use crate::json::{self, JsonValue};
use crate::views::{cmd_fleet_view, cmd_usage_quota, get_agy_quota_line};
use crate::{
    AI_CMDS, C_BOLD, C_DIM, C_LAV, C_MAUVE, C_MUTED, C_PINK, C_RED, C_RESET, C_SKY, C_SUB, C_TEAL,
    C_TEXT, FZF_THEME, PROJECTS, exec_replace, git_summary, has_session, home_dir, is_executable,
    is_valid_name, pad_trunc, prompt_line, pure_engine_bin, run_cmd, run_cmd_stdin, self_exe_path,
    sh_quote, short_path, strip_ansi, time,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;

const FIXED_ORDER: &[(&str, usize)] = &[
    ("assistant", 0),
    ("system", 1),
    ("livepilot", 2),
    ("janenut", 3),
];

fn session_order(name: &str) -> (usize, &str) {
    let ord = FIXED_ORDER
        .iter()
        .find(|(k, _)| *k == name)
        .map_or(99, |(_, v)| *v);
    (ord, name)
}

fn next_auto_name() -> String {
    let mut n = 1usize;
    while has_session(&format!("work-{n}")) {
        n += 1;
    }
    format!("work-{n}")
}

fn attach_or_switch(target: &str, mode: &str, cmd_file: &str) {
    let sess = target.split(':').next().unwrap_or(target);
    if mode == "--popup" {
        let _ = run_cmd("tmux", &["switch-client", "-t", &format!("={sess}")]);
        if target.contains(':') {
            let _ = run_cmd("tmux", &["select-window", "-t", &format!("={target}")]);
        }
    } else if !cmd_file.is_empty() {
        let _ = fs::write(cmd_file, format!("attach\t{target}\n"));
    } else {
        print!("\x1b[2J\x1b[H");
        let _ = io::stdout().flush();
        let mut cmd = Command::new("tmux");
        if target.contains(':') {
            cmd.args(["attach-session", "-t", &format!("={sess}"), ";", "select-window", "-t", &format!("={target}")]);
        } else {
            cmd.args(["attach-session", "-t", &format!("={sess}")]);
        }
        let _ = exec_replace(cmd);
    }
}

fn launch_project_or_session(name: &str, dir: &str, mode: &str, cmd_file: &str) {
    if name == "livepilot" || name == "janenut" {
        cmd_init_projects();
        attach_or_switch(name, mode, cmd_file);
        return;
    }
    if has_session(name) {
        attach_or_switch(name, mode, cmd_file);
        return;
    }
    let prompt = "Read AGENTS.md, HANDOFF.md, or README.md (whichever exist) and run git status -s and git log -n 5 --oneline to understand this project. Summarize the current state briefly in Traditional Chinese and stay ready. Do not modify files or restart services until instructed.";
    let boot_cmd = agy_boot_cmd(prompt);
    if mode == "--popup" {
        let _ = run_cmd("tmux", &["new-session", "-d", "-s", name, "-c", dir, "-n", "ai", &boot_cmd]);
        let _ = run_cmd("tmux", &["switch-client", "-t", &format!("={name}")]);
    } else if !cmd_file.is_empty() {
        let _ = fs::write(cmd_file, format!("project\t{name}\t{dir}\n"));
    } else {
        print!("\x1b[2J\x1b[H");
        let _ = io::stdout().flush();
        let mut cmd = Command::new("tmux");
        cmd.args(["new-session", "-s", name, "-c", dir, "-n", "ai", &boot_cmd]);
        let _ = exec_replace(cmd);
    }
}

fn prompt_new_workspace(mode: &str, cmd_file: &str) -> bool {
    println!("\n  {C_BOLD}{C_SKY}✦ New AI Workspace{C_RESET}");
    let prompt = format!("  {C_DIM}Name [a-z0-9_-] (Enter for auto, q to cancel): {C_RESET}");
    let Some(raw) = prompt_line(&prompt) else {
        return false;
    };
    let mut name = raw.trim().to_string();
    if name == "q" || name == "Q" || name == "-" {
        return false;
    }
    if name.is_empty() {
        name = next_auto_name();
    }
    if !is_valid_name(&name) {
        println!("  {C_RED}Invalid name (use letters, digits, _ or -){C_RESET}");
        std::thread::sleep(Duration::from_secs(1));
        return false;
    }
    let home = home_dir().to_string_lossy().into_owned();
    launch_project_or_session(&name, &home, mode, cmd_file);
    true
}

#[derive(Clone)]
struct WinInfo {
    session: String,
    index: String,
    index_num: i32,
    name: String,
    window_id: String,
    pane_id: String,
    cmd: String,
    attr_status: String,
}

#[derive(Clone)]
struct AgentInfo {
    status: String,
    pane_id: String,
    elapsed_str: String,
}

fn status_prio(st: &str) -> u8 {
    match st {
        "waiting" => 0,
        "working" => 1,
        "done" => 2,
        "idle" => 3,
        _ => 9,
    }
}

pub fn build_workspace_rows() -> String {
    let home = home_dir();
    let in_tmux = env::var("TMUX").is_ok_and(|t| !t.is_empty());
    let cur_sess = if in_tmux {
        run_cmd("tmux", &["display-message", "-p", "#S"]).1.trim().to_string()
    } else {
        String::new()
    };
    let cur_win = if in_tmux {
        run_cmd("tmux", &["display-message", "-p", "#I"]).1.trim().to_string()
    } else {
        String::new()
    };

    let sess_raw = run_cmd(
        "tmux",
        &["list-sessions", "-F", "#{session_name}|#{session_windows}|#{session_attached}|#{pane_current_path}"],
    )
    .1;
    let mut sessions: Vec<(String, String, String, bool)> = Vec::new();
    let mut live_names: HashSet<String> = HashSet::new();
    for ln in sess_raw.lines() {
        let cols: Vec<&str> = ln.split('|').collect();
        if cols.len() < 4 || cols[0].is_empty() || cols[0] == "chief-popup" {
            continue;
        }
        let name = cols[0].to_string();
        live_names.insert(name.clone());
        let gs = git_summary(cols[3]);
        let is_cur = name == cur_sess;
        sessions.push((name, cols[1].to_string(), gs, is_cur));
    }

    let mut proj_rows: Vec<(String, String)> = Vec::new();
    for (pname, rel, _) in PROJECTS {
        let pdir = home.join(rel);
        if pdir.is_dir() && !live_names.contains(*pname) {
            let row = format!(
                "  {C_MUTED}+{C_RESET} {} {}",
                pad_trunc(pname, 13, C_MUTED),
                pad_trunc("open", 4, C_MUTED)
            );
            proj_rows.push((format!("proj\t{}|{}\t{row}", pname, pdir.to_string_lossy()), String::new()));
        }
    }

    let mut win_ai: HashMap<String, AgentInfo> = HashMap::new();
    let mut sess_ai: HashMap<String, AgentInfo> = HashMap::new();
    let eng = pure_engine_bin();
    if is_executable(&eng) {
        let (_, raw_json, _) = run_cmd(&eng.to_string_lossy(), &["json"]);
        if let Ok(JsonValue::Array(items)) = json::parse(raw_json.trim()) {
            for item in items {
                let Some(o) = item.as_object() else { continue };
                let s = o.get("session").and_then(JsonValue::as_str).unwrap_or("");
                if s.is_empty() || s == "chief-popup" {
                    continue;
                }
                let wid = o.get("window_id").and_then(JsonValue::as_str).unwrap_or("");
                let st = o.get("status").and_then(JsonValue::as_str).unwrap_or("idle").to_string();
                let pane_id = o.get("pane_id").and_then(JsonValue::as_str).unwrap_or("").to_string();
                let elapsed_str = o.get("elapsed_str").and_then(JsonValue::as_str).unwrap_or("").to_string();
                let info = AgentInfo { status: st.clone(), pane_id, elapsed_str };
                if !wid.is_empty()
                    && win_ai
                        .get(wid)
                        .is_none_or(|cur| status_prio(&st) < status_prio(&cur.status))
                {
                    win_ai.insert(wid.to_string(), info.clone());
                }
                if sess_ai
                    .get(s)
                    .is_none_or(|cur| status_prio(&st) < status_prio(&cur.status))
                {
                    sess_ai.insert(s.to_string(), info);
                }
            }
        }
    }

    let win_raw = run_cmd(
        "tmux",
        &[
            "list-windows",
            "-a",
            "-F",
            "#{session_name}\t#{window_index}\t#{window_name}\t#{window_id}\t#{pane_id}\t#{pane_current_command}\t#{pane_current_path}\t#{@ai_status}",
        ],
    )
    .1;
    let mut sess_windows: BTreeMap<String, Vec<WinInfo>> = BTreeMap::new();
    for ln in win_raw.lines() {
        let cols: Vec<&str> = ln.split('\t').collect();
        if cols.len() < 8 || cols[0].is_empty() || cols[0] == "chief-popup" {
            continue;
        }
        sess_windows.entry(cols[0].to_string()).or_default().push(WinInfo {
            session: cols[0].to_string(),
            index: cols[1].to_string(),
            index_num: cols[1].parse::<i32>().unwrap_or(999),
            name: cols[2].to_string(),
            window_id: cols[3].to_string(),
            pane_id: cols[4].to_string(),
            cmd: cols[5].to_string(),
            attr_status: cols[7].to_string(),
        });
    }
    for wins in sess_windows.values_mut() {
        wins.sort_by_key(|w| w.index_num);
    }

    sessions.sort_by(|a, b| session_order(&a.0).cmp(&session_order(&b.0)));

    let make_win_row = |w: &WinInfo, urgent: bool| -> (String, String) {
        let ai = win_ai.get(&w.window_id);
        let st = ai
            .map(|a| a.status.as_str())
            .unwrap_or(w.attr_status.as_str());
        let pane_id = ai
            .filter(|a| !a.pane_id.is_empty())
            .map(|a| a.pane_id.as_str())
            .unwrap_or(&w.pane_id);
        let elapsed = ai.map(|a| a.elapsed_str.as_str()).unwrap_or("");
        let is_cur_w = w.session == cur_sess && w.index == cur_win;
        let is_ai = ai.is_some() || AI_CMDS.contains(&w.cmd.trim().to_ascii_lowercase().as_str());
        let (icon, st_col, st_txt): (String, String, String) = match st {
            "waiting" => (format!("{C_PINK}●{C_RESET}"), format!("{C_PINK}{C_BOLD}"), "wait".into()),
            "working" => {
                let t = if elapsed.is_empty() { "run" } else { elapsed };
                (format!("{C_SKY}◐{C_RESET}"), C_SKY.into(), t.chars().take(6).collect())
            }
            "done" => (format!("{C_MAUVE}✦{C_RESET}"), C_MAUVE.into(), "ready".into()),
            _ if is_cur_w => (format!("{C_LAV}●{C_RESET}"), C_LAV.into(), "here".into()),
            _ if is_ai => (format!("{C_MUTED}✦{C_RESET}"), C_MUTED.into(), "idle".into()),
            _ => {
                let t = if w.cmd.is_empty() { "sh" } else { &w.cmd };
                (format!("{C_MUTED}·{C_RESET}"), C_MUTED.into(), t.chars().take(6).collect())
            }
        };
        let win_lbl = format!("{}:{}", w.index, w.name);
        let row = if urgent {
            format!(
                "  {icon} {} {}",
                pad_trunc(&format!("{}:{win_lbl}", w.session), 15, &format!("{C_PINK}{C_BOLD}")),
                pad_trunc(&st_txt, 5, &st_col)
            )
        } else {
            let name_col = if is_cur_w {
                format!("{C_LAV}{C_BOLD}")
            } else if matches!(st, "waiting" | "working" | "done") {
                C_TEXT.into()
            } else {
                C_SUB.into()
            };
            format!(
                "     {icon} {} {}",
                pad_trunc(&win_lbl, 11, &name_col),
                pad_trunc(&st_txt, 6, &st_col)
            )
        };
        let st_meta = match st {
            "waiting" | "working" | "done" | "idle" => st,
            _ if is_ai => "idle",
            _ => "shell",
        };
        (format!("win\t{}:{}|{pane_id}\t{row}", w.session, w.index), st_meta.to_string())
    };

    let mut out_rows: Vec<(String, String)> = Vec::new();
    let mut urgent_rows = Vec::new();
    for (sname, _, _, _) in &sessions {
        if let Some(wins) = sess_windows.get(sname) {
            for w in wins {
                let st = win_ai
                    .get(&w.window_id)
                    .map(|a| a.status.as_str())
                    .unwrap_or(w.attr_status.as_str());
                if st == "waiting" {
                    urgent_rows.push(make_win_row(w, true));
                }
            }
        }
    }
    let has_urgent = !urgent_rows.is_empty();
    out_rows.extend(urgent_rows);
    if has_urgent && !sessions.is_empty() {
        out_rows.push(("sep\t-\t ".to_string(), String::new()));
    }

    for (idx, (name, wins_n, gs, is_cur)) in sessions.iter().enumerate() {
        if idx > 0 {
            out_rows.push(("sep\t-\t ".to_string(), String::new()));
        }
        let ai = sess_ai.get(name);
        let ai_pane = ai.map(|a| a.pane_id.as_str()).unwrap_or("");
        let ai_st = ai.map(|a| a.status.as_str()).unwrap_or("");
        let h_icon = match ai_st {
            "waiting" => format!("{C_PINK}●{C_RESET}"),
            "working" => format!("{C_SKY}✦{C_RESET}"),
            "done" => format!("{C_MAUVE}✦{C_RESET}"),
            _ if name == "assistant" || *is_cur => format!("{C_LAV}✦{C_RESET}"),
            _ => format!("{C_MAUVE}✦{C_RESET}"),
        };
        let meta = if name == "assistant" {
            "chief".to_string()
        } else if !gs.is_empty() {
            format!("{wins_n}w {gs}")
        } else {
            format!("{wins_n}w")
        };
        let hdr_col = if *is_cur {
            format!("{C_LAV}{C_BOLD}")
        } else if name == "assistant" {
            format!("{C_MAUVE}{C_BOLD}")
        } else {
            format!("{C_TEXT}{C_BOLD}")
        };
        let hdr_row = format!(
            "  {h_icon} {} {}",
            pad_trunc(name, 11, &hdr_col),
            pad_trunc(&meta, 7, C_MUTED)
        );
        out_rows.push((format!("sess\t{name}|{ai_pane}\t{hdr_row}"), ai_st.to_string()));
        if let Some(wins) = sess_windows.get(name) {
            for w in wins {
                out_rows.push(make_win_row(w, false));
            }
        }
    }

    if !proj_rows.is_empty() && !sessions.is_empty() {
        out_rows.push(("sep\t-\t ".to_string(), String::new()));
    }
    out_rows.extend(proj_rows);

    let total = out_rows.len();
    let sel_pos: Vec<usize> = out_rows
        .iter()
        .enumerate()
        .filter(|(_, (ln, _))| {
            let k = ln.split('\t').next().unwrap_or("");
            k == "win" || k == "proj"
        })
        .map(|(i, _)| i + 1)
        .collect();

    let mut out = String::new();
    for (idx0, (ln, row_st)) in out_rows.iter().enumerate() {
        let i = idx0 + 1;
        let kind = ln.split('\t').next().unwrap_or("");
        let (nxt, prv, snp) = if let (Some(&first_sel), Some(&last_sel)) = (sel_pos.first(), sel_pos.last()) {
            let nxt = sel_pos.iter().copied().find(|&p| p > i).unwrap_or(last_sel);
            let prv = sel_pos.iter().copied().rev().find(|&p| p < i).unwrap_or(first_sel);
            let snp = if kind == "win" || kind == "proj" {
                i
            } else {
                sel_pos.iter().copied().find(|&p| p > i).unwrap_or(prv)
            };
            (nxt, prv, snp)
        } else {
            ((i + 1).min(total), i.saturating_sub(1).max(1), i)
        };
        out.push_str(&format!("{ln}\t{nxt}\t{prv}\t{snp}\t{row_st}\n"));
    }
    out
}

pub fn pick_init_pos_from_str(
    rows_txt: &str,
    cur_win: &str,
    last_sel_key: &str,
    usage_log_path: &str,
) -> (usize, usize, usize, usize) {
    let lines: Vec<&str> = rows_txt.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return (1, 1, 0, 1);
    }
    let mut parsed: Vec<(usize, &str, &str, &str)> = Vec::new();
    let mut sel_positions = Vec::new();
    let mut win_rows: Vec<(usize, &str, &str)> = Vec::new();
    for (idx0, ln) in lines.iter().enumerate() {
        let idx = idx0 + 1;
        let parts: Vec<&str> = ln.split('\t').collect();
        let kind = parts.first().copied().unwrap_or("");
        let tgt = parts.get(1).copied().unwrap_or("");
        let st = parts.get(6).copied().unwrap_or("");
        parsed.push((idx, kind, tgt, st));
        if kind == "win" || kind == "proj" {
            sel_positions.push(idx);
        }
        if kind == "win" {
            let win_ref = tgt.split('|').next().unwrap_or(tgt);
            win_rows.push((idx, win_ref, st));
        }
    }
    let first_sel = sel_positions.first().copied().unwrap_or(1);
    let last_sel = sel_positions.last().copied().unwrap_or(lines.len());
    let has_sel = usize::from(!sel_positions.is_empty());

    let chosen = (|| {
        if !last_sel_key.is_empty() {
            for &(idx, kind, tgt, _) in &parsed {
                if (kind == "win" || kind == "proj") && format!("{kind}\t{tgt}") == last_sel_key {
                    return idx;
                }
            }
        }
        for &(idx, wref, st) in &win_rows {
            if st == "waiting" && wref != cur_win {
                return idx;
            }
        }
        for &(idx, wref, st) in &win_rows {
            if st == "working" && wref != cur_win {
                return idx;
            }
        }
        let mut open_by_ref: HashMap<&str, usize> = HashMap::new();
        let mut open_by_sess: HashMap<&str, usize> = HashMap::new();
        for &(idx, wref, _) in &win_rows {
            open_by_ref.entry(wref).or_insert(idx);
            let sess = wref.split(':').next().unwrap_or(wref);
            open_by_sess.entry(sess).or_insert(idx);
        }
        let cur_sess = cur_win.split(':').next().unwrap_or(cur_win);
        let mut recent_sess = None;
        if !usage_log_path.is_empty() {
            for path in [usage_log_path.to_string(), format!("{usage_log_path}.1")] {
                let Ok(raw) = fs::read_to_string(&path) else { continue };
                for ln in raw.lines().rev() {
                    let parts: Vec<&str> = ln.split('\t').collect();
                    if parts.len() < 3 {
                        continue;
                    }
                    let ev = parts[1].trim();
                    let det = parts[2].trim();
                    if det.is_empty() || det == "chief-popup" || det.starts_with("chief-popup:") || det.starts_with("__") {
                        continue;
                    }
                    if ev == "window" && det.contains(':') {
                        let mut sp = det.split(':');
                        if let (Some(s), Some(wi)) = (sp.next(), sp.next()) {
                            let ref_s = format!("{s}:{wi}");
                            if ref_s != cur_win
                                && let Some(&idx) = open_by_ref.get(ref_s.as_str())
                            {
                                return idx;
                            }
                        }
                    } else if ev == "session" && recent_sess.is_none() && det != cur_sess
                        && let Some(&idx) = open_by_sess.get(det)
                    {
                        recent_sess = Some(idx);
                    }
                }
            }
        }
        if let Some(idx) = recent_sess {
            return idx;
        }
        for &(idx, wref, _) in &win_rows {
            if wref != cur_win {
                return idx;
            }
        }
        first_sel
    })();
    (first_sel, last_sel, has_sel, chosen)
}

#[cfg(unix)]
fn send_fzf_refresh(sock_path: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let body = b"refresh-preview";
    let req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).is_ok() && stream.write_all(body).is_ok()
}

pub fn cmd_workspace(mode: &str, cmd_file: &str) -> i32 {
    if mode == "--popup" {
        let eng = pure_engine_bin();
        if is_executable(&eng) {
            let _ = Command::new(eng)
                .env_remove("TMUX")
                .args(["track", "hub_open"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
    let self_bin = self_exe_path().to_string_lossy().into_owned();
    let _ = run_cmd("stty", &["-ixon"]);

    let mut last_sel_key = String::new();
    let usage_log = env::var("TMUX_HUB_USAGE_LOG")
        .unwrap_or_else(|_| home_dir().join(".local/state/tmux-ai/usage.log").to_string_lossy().into_owned());

    loop {
        let rows = build_workspace_rows();
        if rows.trim().is_empty() {
            prompt_new_workspace(mode, cmd_file);
            return 0;
        }
        let expect_keys = if mode == "--popup" {
            "i,s,ctrl-s,m,f,u,y,ctrl-y,ctrl-k,n,ctrl-n,r,ctrl-r,x,ctrl-x"
        } else {
            "i,s,ctrl-s,m,f,u,n,ctrl-n,r,ctrl-r,x,ctrl-x"
        };

        let sock_dir = env::temp_dir().join(format!(
            "tmux-hub-fzf-{}-{}",
            std::process::id(),
            time::now_ns()
        ));
        let _ = fs::create_dir_all(&sock_dir);
        #[cfg(unix)]
        let _ = fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700));
        let sock_path = env::var("TMUX_HUB_SOCK_OVERRIDE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| sock_dir.join("fzf.sock"));
        let _ = fs::remove_file(&sock_path);

        let cur_win_ref = env::var("TMUX_HUB_CUR_WIN").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            if env::var("TMUX").is_ok_and(|t| !t.is_empty()) {
                run_cmd("tmux", &["display-message", "-p", "#{session_name}:#{window_index}"]).1.trim().to_string()
            } else {
                String::new()
            }
        });
        let (first_sel, last_sel, has_sel, init_pos) =
            pick_init_pos_from_str(&rows, &cur_win_ref, &last_sel_key, &usage_log);

        let stop_ticker = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_ticker);
        let sock_c = sock_path.clone();
        let ticker = std::thread::spawn(move || {
            for _ in 0..12 {
                if stop_c.load(Ordering::Relaxed) {
                    return;
                }
                if sock_c.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            while !stop_c.load(Ordering::Relaxed) && sock_c.exists() {
                for _ in 0..20 {
                    if stop_c.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if stop_c.load(Ordering::Relaxed) || !sock_c.exists() {
                    break;
                }
                #[cfg(unix)]
                if !send_fzf_refresh(&sock_c) {
                    break;
                }
            }
        });

        let preview_cmd = format!("{} --live-board {{1}} {{2}}", sh_quote(&self_bin));
        let listen_arg = format!("--listen={}", sock_path.to_string_lossy());
        let load_bind = format!("--bind=load:pos({init_pos}),g:pos({first_sel}),G:pos({last_sel})");
        let expect_arg = format!("--expect={expect_keys}");
        let preview_arg = format!("--preview={preview_cmd}");

        let mut fzf = Command::new("fzf");
        fzf.env("FZF_DEFAULT_OPTS", "")
            .args(FZF_THEME)
            .args([
                "--margin=0,0",
                "--padding=1,2",
                &listen_arg,
                "--no-input",
                "--wrap-sign=",
                "--delimiter=\t",
                "--with-nth=3",
                "--bind=l:accept,right:accept,h:abort,left:abort,q:abort,alt-s:abort,alt-S:abort,J:preview-down,K:preview-up,pgdn:preview-half-page-down,pgup:preview-half-page-up,ctrl-d:preview-half-page-down,ctrl-u:preview-half-page-up,R:refresh-preview",
                &load_bind,
                "--bind=j:transform:printf 'pos(%s)' {4}",
                "--bind=down:transform:printf 'pos(%s)' {4}",
                "--bind=scroll-down:transform:printf 'pos(%s)' {4}",
                "--bind=k:transform:printf 'pos(%s)' {5}",
                "--bind=up:transform:printf 'pos(%s)' {5}",
                "--bind=scroll-up:transform:printf 'pos(%s)' {5}",
            ]);
        if has_sel == 1 {
            fzf.arg("--bind=focus:transform:case {1} in win|proj) ;; *) printf 'pos(%s)' {6} ;; esac");
        }
        fzf.args([
            &preview_arg,
            "--preview-window=right,78%,border-left,wrap,follow",
            &expect_arg,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());

        let out = match fzf.spawn() {
            Ok(mut child) => {
                if let Some(mut sin) = child.stdin.take() {
                    let _ = sin.write_all(rows.as_bytes());
                }
                child.wait_with_output().ok()
            }
            Err(_) => None,
        };

        stop_ticker.store(true, Ordering::Relaxed);
        let _ = ticker.join();
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir_all(&sock_dir);

        let Some(o) = out else { return 1 };
        if !o.status.success() {
            return 0;
        }
        let stdout = String::from_utf8_lossy(&o.stdout);
        let mut lines = stdout.lines();
        let key = lines.next().unwrap_or("");
        let sel_line = lines.next().unwrap_or("");
        if sel_line.is_empty() {
            return 0;
        }
        let mut cols = sel_line.split('\t');
        let kind = cols.next().unwrap_or("");
        let target = cols.next().unwrap_or("");
        last_sel_key = format!("{kind}\t{target}");

        let (mut sname, mut win_ref, mut pane_id, mut tgt_pane, mut disp_lbl) =
            (target.to_string(), String::new(), String::new(), String::new(), target.to_string());
        if kind == "win" {
            let (wr, pid) = target.split_once('|').unwrap_or((target, ""));
            win_ref = wr.to_string();
            pane_id = pid.to_string();
            sname = wr.split(':').next().unwrap_or(wr).to_string();
            tgt_pane = if !pane_id.is_empty() { pane_id.clone() } else { format!("={win_ref}") };
            disp_lbl = win_ref.clone();
        } else if kind == "sess" {
            let (sn, pid) = target.split_once('|').unwrap_or((target, ""));
            sname = sn.to_string();
            pane_id = pid.to_string();
            tgt_pane = if !pane_id.is_empty() { pane_id.clone() } else { format!("={sname}:") };
            disp_lbl = sname.clone();
        }

        let eng = pure_engine_bin().to_string_lossy().into_owned();
        match key {
            "m" => cmd_memory(),
            "f" => cmd_fleet_view(true),
            "u" => cmd_usage_quota("7"),
            "i" | "s" | "ctrl-s" => {
                if kind != "sess" && kind != "win" { continue; }
                print!("\x1b[2J\x1b[H\n  {C_BOLD}{C_MAUVE}✦ Insert -> [{disp_lbl}]{C_RESET}\n");
                let prompt = format!("  {C_DIM}Enter prompt to send (blank to cancel):{C_RESET}\n\n  {C_SKY}❯{C_RESET} ");
                if let Some(msg) = prompt_line(&prompt)
                    && !msg.is_empty()
                {
                    let _ = run_cmd_stdin(&eng, &["send", &tgt_pane, "--stdin"], msg.as_bytes());
                }
            }
            "y" | "ctrl-y" => {
                if kind != "sess" && kind != "win" { continue; }
                let _ = run_cmd(&eng, &["approve", &tgt_pane]);
            }
            "ctrl-k" => {
                if kind != "sess" && kind != "win" { continue; }
                let _ = run_cmd(&eng, &["cancel", &tgt_pane]);
            }
            "n" | "ctrl-n" => {
                if prompt_new_workspace(mode, cmd_file) && mode == "--popup" {
                    return 0;
                }
            }
            "r" | "ctrl-r" => {
                if kind != "sess" && kind != "win" { continue; }
                if (kind == "win" && win_ref == "assistant:1") || (kind == "sess" && sname == "assistant") {
                    println!("\n  {C_RED}✦ Chief Page 1 (assistant:1) is permanent and cannot be renamed{C_RESET}");
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
                let p = if kind == "win" {
                    format!("\n  Rename window {C_MAUVE}{win_ref}{C_RESET} to (blank to cancel): ")
                } else {
                    format!("\n  Rename workspace {C_MAUVE}{sname}{C_RESET} to (blank to cancel): ")
                };
                if let Some(raw) = prompt_line(&p) {
                    let nn = raw.trim();
                    if nn.is_empty() { continue; }
                    if is_valid_name(nn) {
                        if kind == "win" {
                            let _ = run_cmd("tmux", &["rename-window", "-t", &format!("={win_ref}"), nn]);
                        } else {
                            let _ = run_cmd("tmux", &["rename-session", "-t", &format!("={sname}"), nn]);
                        }
                    } else {
                        println!("  {C_RED}Invalid name (letters, digits, _ or - only){C_RESET}");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
            "x" | "ctrl-x" => {
                if kind != "sess" && kind != "win" { continue; }
                if kind == "win" {
                    if win_ref == "assistant:1" {
                        println!("\n  {C_RED}✦ Chief Page 1 (assistant:1) is permanent and cannot be closed{C_RESET}");
                        std::thread::sleep(Duration::from_millis(1200));
                        continue;
                    }
                    if let Some(ans) = prompt_line(&format!("\n  {C_RED}Close window \"{win_ref}\"? [y/N]: {C_RESET}"))
                        && (ans == "y" || ans == "Y")
                    {
                        let _ = run_cmd(&eng, &["dismiss", &win_ref]);
                    }
                } else {
                    if sname == "assistant" {
                        println!("\n  {C_RED}✦ Chief Page 1 workspace (assistant) is permanent and cannot be closed{C_RESET}");
                        std::thread::sleep(Duration::from_millis(1200));
                        continue;
                    }
                    if let Some(ans) = prompt_line(&format!("\n  {C_RED}Close workspace \"{sname}\"? All windows inside will stop [y/N]: {C_RESET}"))
                        && (ans == "y" || ans == "Y")
                    {
                        let cur_s = if env::var("TMUX").is_ok_and(|t| !t.is_empty()) {
                            run_cmd("tmux", &["display-message", "-p", "#S"]).1.trim().to_string()
                        } else {
                            String::new()
                        };
                        if mode == "--popup" && sname == cur_s {
                            let alt = run_cmd("tmux", &["list-sessions", "-F", "#S"])
                                .1
                                .lines()
                                .find(|l| {
                                    let s = l.trim();
                                    !s.is_empty() && s != sname && s != "chief-popup"
                                })
                                .map(|s| s.trim().to_string());
                            if let Some(a) = alt {
                                let _ = run_cmd("tmux", &["switch-client", "-t", &format!("={a}")]);
                            }
                        }
                        let _ = run_cmd("tmux", &["kill-session", "-t", &format!("={sname}")]);
                    }
                }
            }
            _ => match kind {
                "sep" => continue,
                "win" => {
                    attach_or_switch(&win_ref, mode, cmd_file);
                    if mode == "--popup" && !pane_id.is_empty() {
                        let _ = run_cmd("tmux", &["select-pane", "-t", &pane_id]);
                    }
                    if !pane_id.is_empty() {
                        let _ = run_cmd(&eng, &["mark-read", &pane_id]);
                    }
                    return 0;
                }
                "sess" => {
                    attach_or_switch(&sname, mode, cmd_file);
                    if mode == "--popup" && !pane_id.is_empty() {
                        let _ = run_cmd("tmux", &["select-pane", "-t", &pane_id]);
                    }
                    if !pane_id.is_empty() {
                        let _ = run_cmd(&eng, &["mark-read", &pane_id]);
                    }
                    return 0;
                }
                "proj" => {
                    let (pname, pdir) = target.split_once('|').unwrap_or((target, ""));
                    launch_project_or_session(pname, pdir, mode, cmd_file);
                    return 0;
                }
                _ => return 0,
            },
        }
    }
}

// ============================================================================
// Live Board Preview (--live-board <kind> <target>)
// ============================================================================

struct PaneRec {
    pane_id: String,
    session: String,
    window_index: String,
    window_name: String,
    pane_index: String,
    cmd: String,
    path: String,
    pane_pid: String,
    win_active: bool,
    pane_active: bool,
}

fn fmt_elapsed(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    }
}

fn is_sep_line(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            matches!(
                c,
                '─' | '━' | '═' | '-' | '=' | '_' | '~' | '·' | '•' | '╭' | '╮' | '╰' | '╯' | '┌' | '┐' | '└' | '┘' | '├' | '┤' | '┬' | '┴' | '┼' | '│' | '┃' | '║' | ' '
            )
        })
}

fn is_noise_line(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.starts_with("? for shortcuts")
        || low.starts_with("esc to cancel")
        || low.starts_with("ctrl+c to interrupt")
        || low.starts_with("press up to edit")
        || low.starts_with("press esc again to rewind")
        || s.starts_with("└ Tip:")
        || low.starts_with("tip:")
        || low.contains("how's the cli experience so far?")
        || (low.contains("[1]") && low.contains("good") && low.contains("[2]") && low.contains("fine"))
        || low.contains("alt+m to send immediately")
        || (low.contains("gemini ")
            && (low.contains("· high")
                || low.contains("· medium")
                || low.contains("· low")
                || low.contains("· flash")
                || low.contains("· pro")))
        || s.chars().filter(|&c| matches!(c, '▄' | '▀' | '█')).count() >= 3
        || matches!(s, "❯" | ">" | "$" | "▸")
}

fn lstrip_keep_ansi(line: &str) -> String {
    let b = line.as_bytes();
    let mut ansi = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < b.len() && (0x30..=0x3f).contains(&b[i]) { i += 1; }
            while i < b.len() && (0x20..=0x2f).contains(&b[i]) { i += 1; }
            if i < b.len() && (0x40..=0x7e).contains(&b[i]) { i += 1; }
            ansi.push_str(&line[start..i]);
            continue;
        }
        if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b']' {
            let start = i;
            i += 2;
            while i < b.len() {
                if b[i] == 0x07 { i += 1; break; }
                if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'\\' { i += 2; break; }
                i += 1;
            }
            ansi.push_str(&line[start..i]);
            continue;
        }
        if b[i] == b' ' || b[i] == b'\t' {
            i += 1;
            continue;
        }
        break;
    }
    if ansi.is_empty() {
        line[i..].to_string()
    } else {
        format!("{ansi}{}", &line[i..])
    }
}

fn clean_progress_lines(text: &str, limit: usize) -> Vec<String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut prev_blank = true;
    let mut prev_plain = String::new();
    for raw in text.lines() {
        let plain = strip_ansi(raw);
        let s = plain.trim();
        if s.is_empty() || is_sep_line(s) {
            if !prev_blank {
                out.push((String::new(), String::new()));
                prev_blank = true;
                prev_plain.clear();
            }
            continue;
        }
        if is_noise_line(s) {
            continue;
        }
        let is_block = s.starts_with("> ")
            || s.starts_with("▸ ")
            || s.starts_with("● ")
            || s.starts_with("○ ")
            || s.starts_with("## ")
            || s.starts_with("### ");
        let is_tool_cont = (s.starts_with("● ") || s.starts_with("○ "))
            && (prev_plain.starts_with("● ")
                || prev_plain.starts_with("○ ")
                || prev_plain.starts_with("⎿ ")
                || prev_plain.starts_with("✦ "));
        if !prev_blank && is_block && !is_tool_cont {
            out.push((String::new(), String::new()));
        }
        let mut colored = lstrip_keep_ansi(raw.trim_end()).replace('✓', "✦");
        if let Some(rest) = colored.strip_prefix("⎿ ").or_else(|| colored.strip_prefix("↳ ")) {
            colored = lstrip_keep_ansi(rest);
        }
        out.push((s.to_string(), colored));
        prev_blank = false;
        prev_plain = s.to_string();
    }
    while out.last().is_some_and(|(p, _)| p.is_empty()) {
        out.pop();
    }
    let start = out.len().saturating_sub(limit);
    let mut slice: Vec<(String, String)> = out[start..].to_vec();
    let first_non_empty = slice.iter().position(|(p, _)| !p.is_empty()).unwrap_or(slice.len());
    slice.drain(..first_non_empty);
    slice.into_iter().map(|(_, c)| c).collect()
}

fn classify_cap(text: &str) -> &'static str {
    let lines: Vec<String> = text
        .lines()
        .map(strip_ansi)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let tail = lines.iter().rev().take(8).rev().cloned().collect::<Vec<_>>().join("\n").to_ascii_lowercase();
    let work_tail = lines.iter().rev().take(16).rev().cloned().collect::<Vec<_>>().join("\n");
    let work_low = work_tail.to_ascii_lowercase();
    let last_few = lines.iter().rev().take(6).rev().cloned().collect::<Vec<_>>().join("\n").to_ascii_lowercase();
    let spinners = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏', '⣷', '⣯', '⣟', '⡿', '⢿', '⣻', '⣽', '⣾'];
    let working = [
        "esc to cancel", "ctrl+c to interrupt", "running command...", "thinking...",
        "working...", "generating...", "searching...", "reading...", "editing...", "planning...", "running (",
    ];
    let waiting = [
        "allow once", "allow always", "do you want to proceed", "approve this",
        "enter to select", "↑/↓ to navigate", "select an option", "choose an option",
        "press enter to confirm", "[y/n]", "(y/n)",
    ];
    if work_tail.chars().any(|c| spinners.contains(&c)) || working.iter().any(|m| last_few.contains(m)) {
        return "working";
    }
    if tail.contains("press up to edit queued message")
        && (text.chars().any(|c| spinners.contains(&c)) || working.iter().any(|m| work_low.contains(m)))
    {
        return "working";
    }
    if waiting.iter().any(|m| tail.contains(m)) {
        return "waiting";
    }
    "idle"
}

fn detect_child_ai(pane_pid: &str) -> String {
    if pane_pid.is_empty() || !pane_pid.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    if !Path::new("/proc").is_dir() {
        return String::new();
    }
    let mut stack = vec![pane_pid.to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(pane_pid.to_string());
    let mut kids = Vec::new();
    while let Some(cur) = stack.pop() {
        let tpath = format!("/proc/{cur}/task/{cur}/children");
        if let Ok(txt) = fs::read_to_string(&tpath) {
            for ch in txt.split_whitespace() {
                if seen.insert(ch.to_string()) {
                    kids.push(ch.to_string());
                    stack.push(ch.to_string());
                }
            }
        }
    }
    for pid in kids {
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            let cl = comm.trim().to_ascii_lowercase();
            if AI_CMDS.contains(&cl.as_str()) {
                return cl;
            }
        }
        if let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) {
            let cmdline = String::from_utf8_lossy(&raw).replace('\0', " ").to_ascii_lowercase();
            for tok in cmdline.split_whitespace() {
                let base = Path::new(tok).file_name().and_then(|n| n.to_str()).unwrap_or("");
                if AI_CMDS.contains(&base) {
                    return base.to_string();
                }
            }
        }
    }
    String::new()
}

struct GitInfo {
    branch: String,
    dirty_lines: Vec<String>,
    last_commit: String,
}

fn get_git_info(path: &str) -> Option<GitInfo> {
    if path.is_empty() || !Path::new(path).is_dir() {
        return None;
    }
    let (rc, br_out, _) = run_cmd("git", &["-C", path, "branch", "--show-current"]);
    if rc != 0 {
        return None;
    }
    let mut branch = br_out.trim().to_string();
    if branch.is_empty() {
        let h = run_cmd("git", &["-C", path, "rev-parse", "--short", "HEAD"]).1;
        branch = if h.trim().is_empty() { "detached".to_string() } else { h.trim().to_string() };
    }
    let st = run_cmd("git", &["-C", path, "status", "--porcelain"]).1;
    let dirty_lines: Vec<String> = st.lines().filter(|l| !l.trim().is_empty()).map(String::from).collect();
    let last_commit = run_cmd("git", &["-C", path, "log", "-n", "1", "--format=%h %s"]).1.trim().to_string();
    Some(GitInfo { branch, dirty_lines, last_commit })
}

pub fn render_live_board(kind: &str, target: &str) -> String {
    let home = home_dir().to_string_lossy().into_owned();
    let mut out = String::new();
    let now = time::now_ts();

    if kind == "sep" {
        out.push_str(&format!("{C_LAV}{C_BOLD}✦ AI Hub{C_RESET}  {C_MUTED}Navigate projects & windows (j/k){C_RESET}\n"));
    } else if kind == "proj" {
        let (pname, pdir) = target.split_once('|').unwrap_or((target, ""));
        out.push_str(&format!("{C_LAV}{C_BOLD}✦ Project: {pname}{C_RESET}  {C_MUTED}[stopped · Enter to launch]{C_RESET}\n"));
        if let Some(gi) = get_git_info(pdir) {
            let d_col = if !gi.dirty_lines.is_empty() { C_TEAL } else { C_MAUVE };
            let d_txt = if !gi.dirty_lines.is_empty() { format!("{} modified", gi.dirty_lines.len()) } else { "clean".to_string() };
            out.push_str(&format!("{d_col}⎇ {}{C_RESET}  {C_MUTED}·{C_RESET}  {d_col}{d_txt}{C_RESET}  {C_MUTED}·  {}{C_RESET}\n\n", gi.branch, short_path(pdir, &home)));
            let log3 = run_cmd("git", &["-C", pdir, "log", "-n", "3", "--format=%h %s"]).1;
            if !log3.trim().is_empty() {
                out.push_str(&format!("{C_MAUVE}Recent Commits{C_RESET}\n"));
                for cl in log3.lines() {
                    out.push_str(&format!("{C_SUB}{cl}{C_RESET}\n"));
                }
            }
            if !gi.dirty_lines.is_empty() {
                out.push_str(&format!("\n{C_TEAL}Working Tree{C_RESET}\n"));
                for dl in gi.dirty_lines.iter().take(5) {
                    out.push_str(&format!("{C_MUTED}{dl}{C_RESET}\n"));
                }
            }
        } else {
            out.push_str(&format!("{C_MUTED}{}{C_RESET}\n", short_path(pdir, &home)));
        }
    } else {
        let state_path = home_dir().join(".local/state/tmux-ai/state.json");
        let state_panes: BTreeMap<String, JsonValue> = fs::read_to_string(&state_path)
            .ok()
            .and_then(|raw| json::parse(&raw).ok())
            .and_then(|v| v.as_object().and_then(|o| o.get("panes")).and_then(JsonValue::as_object).cloned())
            .unwrap_or_default();

        let lp_out = run_cmd(
            "tmux",
            &[
                "list-panes",
                "-a",
                "-F",
                "#{pane_id}\t#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_current_command}\t#{pane_current_path}\t#{pane_pid}\t#{window_active}\t#{pane_active}",
            ],
        )
        .1;
        let mut all_panes = Vec::new();
        for ln in lp_out.lines() {
            let ps: Vec<&str> = ln.split('\t').collect();
            if ps.len() < 10 || ps[1] == "chief-popup" {
                continue;
            }
            all_panes.push(PaneRec {
                pane_id: ps[0].to_string(),
                session: ps[1].to_string(),
                window_index: ps[2].to_string(),
                window_name: ps[3].to_string(),
                pane_index: ps[4].to_string(),
                cmd: ps[5].to_string(),
                path: ps[6].to_string(),
                pane_pid: ps[7].to_string(),
                win_active: ps[8] == "1",
                pane_active: ps[9] == "1",
            });
        }
        let (tref, tpid) = target.split_once('|').unwrap_or((target, ""));
        let sel = if !tpid.is_empty() {
            all_panes.iter().find(|p| p.pane_id == tpid)
        } else {
            None
        }
        .or_else(|| {
            if tref.is_empty() {
                return None;
            }
            if let Some((sp, wp)) = tref.split_once(':') {
                let (wi, pi) = wp.split_once('.').unwrap_or((wp, ""));
                all_panes.iter().find(|p| {
                    p.session == sp
                        && (p.window_index == wi || p.window_name == wi)
                        && (pi.is_empty() || p.pane_index == pi)
                })
            } else {
                all_panes
                    .iter()
                    .find(|p| p.session == tref && p.win_active && p.pane_active)
                    .or_else(|| all_panes.iter().find(|p| p.session == tref))
            }
        });

        let Some(sel) = sel else {
            out.push_str(&format!("{C_MUTED}✦ Target unavailable: {target}{C_RESET}\n\n{C_MAUVE}✦ Quota{C_RESET}  {C_SUB}{}{C_RESET}\n", get_agy_quota_line()));
            return out;
        };

        let (rc_c, cap, _) = run_cmd("tmux", &["capture-pane", "-e", "-p", "-J", "-t", &sel.pane_id, "-S", "-200"]);
        let cap = if rc_c == 0 { cap } else { String::new() };
        let cap_plain = strip_ansi(&cap).to_ascii_lowercase();
        let st_rec = state_panes.get(&sel.pane_id).and_then(JsonValue::as_object);
        let cmd_l = sel.cmd.trim().to_ascii_lowercase();
        let child_ai = if AI_CMDS.contains(&cmd_l.as_str()) {
            String::new()
        } else {
            detect_child_ai(&sel.pane_pid)
        };
        let has_ai_chrome = ["? for shortcuts", "esc to cancel", "gemini ", "claude code", "openai codex", "press shift+tab", "press up to edit", "model selection", "ctrl+o to expand", "alt+m to send"]
            .iter()
            .any(|m| cap_plain.contains(m));
        let is_ai = AI_CMDS.contains(&cmd_l.as_str()) || !child_ai.is_empty() || st_rec.is_some() || has_ai_chrome;
        let ai_cli = if AI_CMDS.contains(&cmd_l.as_str()) {
            cmd_l.as_str()
        } else if !child_ai.is_empty() {
            child_ai.as_str()
        } else if is_ai {
            "agy"
        } else {
            sel.cmd.as_str()
        };

        let (st_col, st_lbl) = if is_ai {
            let mut live_st = if !cap.is_empty() {
                classify_cap(&cap)
            } else {
                st_rec.and_then(|o| o.get("status")).and_then(JsonValue::as_str).unwrap_or("idle")
            };
            if live_st == "idle" && st_rec.and_then(|o| o.get("status")).and_then(JsonValue::as_str) == Some("done") {
                live_st = "done";
            }
            let el_s = st_rec
                .and_then(|o| o.get("since"))
                .and_then(JsonValue::as_f64)
                .map(|since| format!(" · {}", fmt_elapsed(now - since)))
                .unwrap_or_default();
            match live_st {
                "waiting" => (format!("{C_PINK}{C_BOLD}"), format!("{ai_cli} · waiting{el_s}")),
                "working" => (C_SKY.to_string(), format!("{ai_cli} · running{el_s}")),
                "done" => (C_MAUVE.to_string(), format!("{ai_cli} · ready{el_s}")),
                _ => (C_LAV.to_string(), format!("{ai_cli} · idle{el_s}")),
            }
        } else {
            (C_MUTED.to_string(), if sel.cmd.is_empty() { "shell".to_string() } else { sel.cmd.clone() })
        };

        out.push_str(&format!(
            "{C_LAV}{C_BOLD}✦ {}:{} {}{C_RESET}  {st_col}[{st_lbl}]{C_RESET}\n",
            sel.session, sel.window_index, sel.window_name
        ));
        if let Some(gi) = get_git_info(&sel.path) {
            let d_col = if !gi.dirty_lines.is_empty() { C_TEAL } else { C_MAUVE };
            let d_txt = if !gi.dirty_lines.is_empty() { format!("{} modified", gi.dirty_lines.len()) } else { "clean".to_string() };
            let cm = if !gi.last_commit.is_empty() {
                format!("  {C_MUTED}·  {C_SUB}{}{C_RESET}", gi.last_commit)
            } else {
                String::new()
            };
            out.push_str(&format!("{d_col}⎇ {}{C_RESET}  {C_MUTED}·{C_RESET}  {d_col}{d_txt}{C_RESET}{cm}\n", gi.branch));
        } else {
            out.push_str(&format!("{C_MUTED}{}{C_RESET}\n", short_path(&sel.path, &home)));
        }
        out.push('\n');
        let real_lines = clean_progress_lines(&cap, 42);
        if real_lines.is_empty() {
            out.push_str(&format!("{C_MUTED}(no output yet){C_RESET}\n"));
        } else {
            for ln in real_lines {
                if ln.is_empty() {
                    out.push('\n');
                } else {
                    out.push_str(&format!("{ln}{C_RESET}\n"));
                }
            }
        }
    }

    out.push_str(&format!("\n{C_MAUVE}✦ Quota{C_RESET}  {C_SUB}{}{C_RESET}\n", get_agy_quota_line()));
    out
}
