//! Refined TTY-aware Catppuccin Mocha (zero-orange, zero-emoji) formatters and JSON serializers
//! for `pure-tasks list`, `tree`, and `show`.

use pure_common::json::push_json_str;
use pure_common::time::civil_from_days;
use pure_fsm::task_fsm::{
    DerivedState, Priority, TaskRecord, TaskSchedulerDecision, TaskState, normalize_repo,
    parse_rfc3339_utc, pick_next_ready_filtered,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;

#[cfg(unix)]
use std::ffi::c_int;

#[cfg(unix)]
unsafe extern "C" {
    fn isatty(fd: c_int) -> c_int;
}

/// Cold Catppuccin Mocha palette (strictly zero `#fab387` orange, zero emojis).
struct Palette {
    enabled: bool,
}

impl Palette {
    const RESET: &'static str = "\x1b[0m";
    const BOLD: &'static str = "\x1b[1m";
    const DIM: &'static str = "\x1b[2m";
    const TEXT: &'static str = "\x1b[38;2;205;214;244m";
    const SUBTEXT: &'static str = "\x1b[38;2;166;173;200m";
    const MUTED: &'static str = "\x1b[38;2;108;112;134m";
    const BLUE: &'static str = "\x1b[38;2;137;180;250m";
    const MAUVE: &'static str = "\x1b[38;2;203;166;247m";
    const TEAL: &'static str = "\x1b[38;2;148;226;213m";
    const SKY: &'static str = "\x1b[38;2;137;220;235m";
    const LAVENDER: &'static str = "\x1b[38;2;180;190;254m";
    const GREEN: &'static str = "\x1b[38;2;166;227;161m";
    const YELLOW: &'static str = "\x1b[38;2;249;226;175m";
    const RED: &'static str = "\x1b[38;2;243;139;168m";

    fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("{code}{text}{}", Self::RESET)
        } else {
            text.to_string()
        }
    }

    fn paint_bold(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("{}{code}{text}{}", Self::BOLD, Self::RESET)
        } else {
            text.to_string()
        }
    }

    fn status_color(&self, st: TaskState) -> &'static str {
        match st {
            TaskState::Open => Self::BLUE,
            TaskState::Review => Self::MAUVE,
            TaskState::Backlog => Self::SKY,
            TaskState::BlockedOwner => Self::YELLOW,
            TaskState::Done => Self::GREEN,
            TaskState::Dropped => Self::MUTED,
        }
    }

    fn prio_color(&self, p: Priority) -> &'static str {
        match p {
            Priority::P0 => Self::RED,
            Priority::P1 => Self::YELLOW,
            Priority::P2 => Self::SUBTEXT,
            Priority::P3 => Self::MUTED,
        }
    }
}

/// Detects whether ANSI colors should be emitted on stdout.
/// Enabled ONLY when stdout is a TTY, `NO_COLOR` is unset, and `TERM != "dumb"`.
pub fn stdout_use_color() -> bool {
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if env::var("TERM").ok().as_deref() == Some("dumb") {
        return false;
    }
    #[cfg(unix)]
    {
        unsafe { isatty(1) == 1 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn iso_utc_from_epoch(epoch_s: u64) -> String {
    let secs = epoch_s as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub fn age_hours(ts_raw: &str, now_epoch_s: u64) -> Option<f64> {
    let parsed = parse_rfc3339_utc(ts_raw).ok()?;
    let diff = (now_epoch_s as i64 - parsed).max(0);
    Some((diff as f64) / 3600.0)
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn fmt_age(hours: Option<f64>) -> String {
    let Some(h) = hours else {
        return "?".to_string();
    };
    if h < 1.0 {
        format!("{}m", (h * 60.0).round() as u64)
    } else if h < 48.0 {
        format!("{h:.1}h")
    } else {
        format!("{:.1}d", h / 24.0)
    }
}

pub fn fmt_duration_short(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let mins = secs.div_ceil(60);
        format!("{mins}m")
    } else if secs < 86_400 {
        format!("{:.1}h", (secs as f64) / 3600.0)
    } else {
        format!("{:.1}d", (secs as f64) / 86_400.0)
    }
}

pub fn status_rank(st: TaskState) -> u8 {
    match st {
        TaskState::Open => 0,
        TaskState::Review => 1,
        TaskState::Backlog => 2,
        TaskState::BlockedOwner => 3,
        TaskState::Done => 4,
        TaskState::Dropped => 5,
    }
}

pub fn find_unmet_deps(tasks: &BTreeMap<String, TaskRecord>, deps: &[String]) -> Vec<String> {
    deps.iter()
        .filter(|dep| match tasks.get(dep.as_str()) {
            Some(dt) => dt.status != TaskState::Done,
            None => true,
        })
        .cloned()
        .collect()
}

/// Computes the human-readable derived status label used in `tree`, `show`, and JSON views.
pub fn derived_label(
    rec: &TaskRecord,
    sched: &TaskSchedulerDecision,
    now_epoch_s: u64,
) -> String {
    match rec.status {
        TaskState::Open => "open".to_string(),
        TaskState::Review => "review".to_string(),
        TaskState::BlockedOwner => "blocked_owner".to_string(),
        TaskState::Done => "done".to_string(),
        TaskState::Dropped => "dropped".to_string(),
        TaskState::Backlog => {
            if sched.cycles.contains(&rec.id) {
                return "backlog:blocked_cycle".to_string();
            }
            match sched.derived.get(&rec.id) {
                Some(DerivedState::BlockedCycle) => "backlog:blocked_cycle".to_string(),
                Some(DerivedState::BlockedDep) => "backlog:blocked_dep".to_string(),
                Some(DerivedState::RetryWait) => {
                    if !rec.retry_after_invalid
                        && let Some(ra) = rec.retry_after
                        && ra > now_epoch_s
                    {
                        format!("backlog:retry {}", fmt_duration_short(ra - now_epoch_s))
                    } else {
                        "backlog:retry_wait".to_string()
                    }
                }
                Some(DerivedState::Ready) => {
                    if sched.wip_locked_repos.contains(&normalize_repo(&rec.repo)) {
                        "backlog:wip_locked".to_string()
                    } else {
                        "backlog:ready".to_string()
                    }
                }
                None => "backlog".to_string(),
            }
        }
    }
}

fn acceptance_done_count(rec: &TaskRecord) -> (usize, usize) {
    let total = rec.acceptance.len();
    let done = rec.acceptance.iter().filter(|a| a.done).count();
    (done, total)
}

/// Strips ANSI escape sequences (7-bit CSI/OSC/ESC and 8-bit CSI `\u{009B}`) and removes all
/// C0 (`0x00..=0x1F`, collapsing `\r`/`\n`/`\t` to single spaces) and C1 (`0x7F..=0x9F`) control
/// characters so untrusted ledger strings can never inject terminal escapes or forge table rows.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut chars = raw.chars().peekable();
    let mut out = String::with_capacity(raw.len());
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // 7-bit CSI: ESC [ <params 0x30..=0x3F>* <interm 0x20..=0x2F>* <final 0x40..=0x7E>
                    chars.next();
                    while let Some(&c) = chars.peek() {
                        let u = c as u32;
                        chars.next();
                        if (0x40..=0x7E).contains(&u) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC: ESC ] ... (BEL | ST (0x9C) | ESC \)
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' || c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(c) if (0x20..=0x7E).contains(&(c as u32)) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            // 8-bit CSI
            while let Some(&c) = chars.peek() {
                let u = c as u32;
                chars.next();
                if (0x40..=0x7E).contains(&u) {
                    break;
                }
            }
            continue;
        }
        match ch {
            '\r' | '\n' | '\t' => {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            c if (c as u32) <= 0x1F || (0x7F..=0x9F).contains(&(c as u32)) => {}
            c => out.push(c),
        }
    }
    out
}

/// Zero-dependency East-Asian terminal column width (`2` for CJK/Fullwidth, `0` for combining/control, `1` otherwise).
pub fn char_display_width(c: char) -> usize {
    let u = c as u32;
    if u <= 0x1F || (0x7F..=0x9F).contains(&u) {
        return 0;
    }
    // Combining diacritical marks / zero-width joiners
    if (0x0300..=0x036F).contains(&u)
        || (0x1AB0..=0x1AFF).contains(&u)
        || (0x1DC0..=0x1DFF).contains(&u)
        || (0x20D0..=0x20FF).contains(&u)
        || (0xFE20..=0xFE2F).contains(&u)
        || matches!(u, 0x200B..=0x200F | 0xFEFF)
    {
        return 0;
    }
    // East Asian Wide / Fullwidth blocks (CJK, Hangul, Kana, Fullwidth ASCII/punctuation)
    if (0x1100..=0x115F).contains(&u)
        || (0x2E80..=0x303E).contains(&u)
        || (0x3041..=0x33FF).contains(&u)
        || (0x3400..=0x4DBF).contains(&u)
        || (0x4E00..=0xA4CF).contains(&u)
        || (0xAC00..=0xD7A3).contains(&u)
        || (0xF900..=0xFAFF).contains(&u)
        || (0xFE10..=0xFE19).contains(&u)
        || (0xFE30..=0xFE6F).contains(&u)
        || (0xFF01..=0xFF60).contains(&u)
        || (0xFFE0..=0xFFE6).contains(&u)
        || (0x20000..=0x3FFFD).contains(&u)
    {
        return 2;
    }
    1
}

pub fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

pub fn truncate_display_width(s: &str, max_width: usize) -> String {
    if display_width(s) <= max_width {
        return s.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let limit = max_width - 1;
    let mut out = String::with_capacity(s.len());
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = char_display_width(ch);
        if w + cw > limit {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push('…');
    out
}

fn pad_right(s: &str, width: usize) -> String {
    let w = display_width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

fn pad_left(s: &str, width: usize) -> String {
    let w = display_width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{}{s}", " ".repeat(width - w))
    }
}

fn build_inline_badges(
    rec: &TaskRecord,
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
    pal: &Palette,
) -> Vec<String> {
    let mut badges = Vec::new();
    let (acc_done, acc_total) = acceptance_done_count(rec);
    if acc_total > 0 {
        let txt = format!("[{acc_done}/{acc_total}]");
        let color = if acc_done == acc_total {
            Palette::GREEN
        } else {
            Palette::TEAL
        };
        badges.push(pal.paint(color, &txt));
    }
    if let Some(ref adr) = rec.adr_ref {
        badges.push(pal.paint(Palette::MAUVE, adr));
    }
    if !rec.depends_on.is_empty() {
        let unmet = find_unmet_deps(all_tasks, &rec.depends_on);
        if unmet.is_empty() {
            badges.push(pal.paint(Palette::GREEN, "deps:ok"));
        } else {
            badges.push(pal.paint(
                Palette::RED,
                &format!("deps:{}/{}", unmet.len(), rec.depends_on.len()),
            ));
        }
    }
    if let Some(ref owner) = rec.owner {
        let o_clean = sanitize_terminal_text(owner);
        badges.push(pal.paint(Palette::SKY, &format!("owner:{o_clean}")));
    }
    if !rec.retry_after_invalid
        && let Some(ra) = rec.retry_after
        && ra > now_epoch_s
    {
        badges.push(pal.paint(
            Palette::YELLOW,
            &format!("retry:{}", fmt_duration_short(ra - now_epoch_s)),
        ));
    }
    if !rec.src_msgs.is_empty() {
        badges.push(pal.paint(Palette::MUTED, &format!("srcs:{}", rec.src_msgs.len())));
    }
    badges
}

fn append_verbose_details(
    out: &mut String,
    rec: &TaskRecord,
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
    indent: &str,
    pal: &Palette,
) {
    let key_col = |k: &str| pal.paint(Palette::MUTED, k);
    if let Some(ref g) = rec.goal {
        let _ = writeln!(out, "{indent}{} {}", key_col("goal:"), sanitize_terminal_text(g));
    }
    if let Some(ref s) = rec.scope {
        let _ = writeln!(out, "{indent}{} {}", key_col("scope:"), sanitize_terminal_text(s));
    }
    if !rec.why.is_empty() {
        let _ = writeln!(out, "{indent}{} {}", key_col("why:"), sanitize_terminal_text(&rec.why));
    }
    if !rec.falsification.is_empty() {
        let _ = writeln!(
            out,
            "{indent}{} {}",
            key_col("falsification:"),
            sanitize_terminal_text(&rec.falsification)
        );
    }
    if !rec.depends_on.is_empty() {
        let dep_strs: Vec<String> = rec
            .depends_on
            .iter()
            .map(|d| match all_tasks.get(d) {
                Some(dt) => format!("{d} ({})", dt.status),
                None => format!("{d} (missing)"),
            })
            .collect();
        let _ = writeln!(out, "{indent}{} {}", key_col("deps:"), dep_strs.join(", "));
    }
    if !rec.acceptance.is_empty() {
        let (done, total) = acceptance_done_count(rec);
        let _ = writeln!(out, "{indent}{} [{done}/{total}]", key_col("accept:"));
        for (idx, item) in rec.acceptance.iter().enumerate() {
            let mark = if item.done {
                pal.paint(Palette::GREEN, "[x]")
            } else {
                pal.paint(Palette::MUTED, "[ ]")
            };
            let _ = writeln!(
                out,
                "{indent}  {}. {mark} {}",
                idx + 1,
                sanitize_terminal_text(&item.text)
            );
        }
    }
    if !rec.src_msgs.is_empty() {
        let _ = writeln!(
            out,
            "{indent}{} {}",
            key_col(&format!("src_msgs ({}):", rec.src_msgs.len())),
            rec.src_msgs.join(", ")
        );
    }
    if rec.owner.is_some() || rec.lease_until.is_some() {
        let mut parts = Vec::new();
        if let Some(ref o) = rec.owner {
            parts.push(format!("owner={}", sanitize_terminal_text(o)));
        }
        if let Some(lu) = rec.lease_until {
            let rem = if lu > now_epoch_s {
                format!(" ({} left)", fmt_duration_short(lu - now_epoch_s))
            } else {
                " (expired)".to_string()
            };
            parts.push(format!("lease_until={lu}{rem}"));
        }
        let _ = writeln!(out, "{indent}{} {}", key_col("lease:"), parts.join(" "));
    }
    if !rec.evidence.is_empty() {
        let _ = writeln!(
            out,
            "{indent}{} {}",
            key_col("evidence:"),
            sanitize_terminal_text(&rec.evidence)
        );
    }
    if !rec.rejected.is_empty() {
        let clean_rej: Vec<String> = rec
            .rejected
            .iter()
            .map(|r| sanitize_terminal_text(r))
            .collect();
        let _ = writeln!(
            out,
            "{indent}{} {}",
            key_col(&format!("rejected ({}):", rec.rejected.len())),
            clean_rej.join(" | ")
        );
    }
    if !rec.note.is_empty() {
        let _ = writeln!(out, "{indent}{} {}", key_col("note:"), sanitize_terminal_text(&rec.note));
    }
}

/// Renders the refined aligned `list` table (zero raw multi-ID `src=` wall by default).
pub fn render_list_table(
    rows: &[&TaskRecord],
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
    show_all: bool,
    verbose: bool,
    use_color: bool,
) -> String {
    if rows.is_empty() {
        return "TASKS (none)\n".to_string();
    }
    let pal = Palette::new(use_color);
    const REPO_COL_CAP: usize = 18;

    let mut w_status = "STATUS".len();
    let mut w_age = "AGE".len();
    let mut w_repo = "REPO".len();
    let mut w_id = "ID".len();

    let ages: Vec<String> = rows
        .iter()
        .map(|r| {
            let ts = if !r.updated_ts.is_empty() {
                r.updated_ts.as_str()
            } else {
                r.created_ts.as_str()
            };
            fmt_age(age_hours(ts, now_epoch_s))
        })
        .collect();

    let repos_clean: Vec<String> = rows
        .iter()
        .map(|r| {
            let raw = if r.repo.is_empty() { "-" } else { r.repo.as_str() };
            truncate_display_width(&sanitize_terminal_text(raw), REPO_COL_CAP)
        })
        .collect();

    for ((r, age), repo_disp) in rows.iter().zip(ages.iter()).zip(repos_clean.iter()) {
        w_status = w_status.max(r.status.as_str().len());
        w_age = w_age.max(age.len());
        w_repo = w_repo.max(display_width(repo_disp));
        w_id = w_id.max(display_width(&r.id));
    }

    let mut out = String::with_capacity(rows.len() * 128 + 128);
    let hdr = format!(
        "{}  {}  {}  {}  {}  {}",
        pad_right("STATUS", w_status),
        "PRIO",
        pad_left("AGE", w_age),
        pad_right("REPO", w_repo),
        pad_right("ID", w_id),
        "TITLE"
    );
    let _ = writeln!(out, "{}", pal.paint_bold(Palette::SKY, &hdr));

    let mut c_open = 0usize;
    let mut c_review = 0usize;
    let mut c_backlog = 0usize;
    let mut c_blocked = 0usize;
    let mut c_done = 0usize;
    let mut c_dropped = 0usize;

    for ((r, age), repo_disp) in rows.iter().zip(ages.iter()).zip(repos_clean.iter()) {
        match r.status {
            TaskState::Open => c_open += 1,
            TaskState::Review => c_review += 1,
            TaskState::Backlog => c_backlog += 1,
            TaskState::BlockedOwner => c_blocked += 1,
            TaskState::Done => c_done += 1,
            TaskState::Dropped => c_dropped += 1,
        }
        let st_cell = pal.paint(
            pal.status_color(r.status),
            &pad_right(r.status.as_str(), w_status),
        );
        let prio_cell = pal.paint(pal.prio_color(r.priority), &pad_right(r.priority.as_str(), 4));
        let age_cell = pal.paint(Palette::MUTED, &pad_left(age, w_age));
        let repo_cell = pal.paint(Palette::TEAL, &pad_right(repo_disp, w_repo));
        let id_cell = pal.paint(Palette::LAVENDER, &pad_right(&r.id, w_id));
        let title_clean = sanitize_terminal_text(&r.title);
        let title_cell = pal.paint(Palette::TEXT, &title_clean);
        let badges = build_inline_badges(r, all_tasks, now_epoch_s, &pal);
        if badges.is_empty() {
            let _ = writeln!(
                out,
                "{st_cell}  {prio_cell}  {age_cell}  {repo_cell}  {id_cell}  {title_cell}"
            );
        } else {
            let _ = writeln!(
                out,
                "{st_cell}  {prio_cell}  {age_cell}  {repo_cell}  {id_cell}  {title_cell}  {}",
                badges.join(" ")
            );
        }
        if verbose {
            append_verbose_details(&mut out, r, all_tasks, now_epoch_s, "    ", &pal);
        }
    }

    let footer = if show_all || c_done > 0 || c_dropped > 0 {
        format!(
            "TOTAL {} (open={c_open} review={c_review} backlog={c_backlog} blocked_owner={c_blocked} done={c_done} dropped={c_dropped})",
            rows.len()
        )
    } else {
        format!(
            "TOTAL {} (open={c_open} review={c_review} backlog={c_backlog} blocked_owner={c_blocked})",
            rows.len()
        )
    };
    let _ = writeln!(out, "{}", pal.paint(Palette::SUBTEXT, &footer));
    out
}

fn colorize_derived_badge(badge: &str, pal: &Palette) -> String {
    let wrapped = format!("[{badge}]");
    let color = if badge == "open" {
        Palette::BLUE
    } else if badge == "review" {
        Palette::MAUVE
    } else if badge == "done" {
        Palette::GREEN
    } else if badge == "dropped" {
        Palette::MUTED
    } else if badge == "blocked_owner" || badge.starts_with("backlog:retry") {
        Palette::YELLOW
    } else if badge == "backlog:ready" {
        Palette::TEAL
    } else if badge.contains("blocked_cycle") || badge.contains("blocked_dep") {
        Palette::RED
    } else {
        Palette::SKY
    };
    pal.paint(color, &wrapped)
}

#[allow(clippy::too_many_arguments)]
fn render_tree_node(
    out: &mut String,
    id: &str,
    prefix: &str,
    is_last: bool,
    is_root: bool,
    children_map: &BTreeMap<String, Vec<String>>,
    all_tasks: &BTreeMap<String, TaskRecord>,
    sched: &TaskSchedulerDecision,
    now_epoch_s: u64,
    verbose: bool,
    pal: &Palette,
    expanded: &mut BTreeSet<String>,
    active_stack: &mut BTreeSet<String>,
) {
    let Some(rec) = all_tasks.get(id) else {
        return;
    };
    let branch = if is_root {
        ""
    } else if is_last {
        "└─ "
    } else {
        "├─ "
    };
    let branch_painted = pal.paint(Palette::MUTED, branch);
    let badge = derived_label(rec, sched, now_epoch_s);
    let badge_painted = colorize_derived_badge(&badge, pal);
    let id_painted = pal.paint(Palette::LAVENDER, id);

    // Diamond DAG / shared reference guard: if already expanded elsewhere (or on current stack), emit `(ref)`.
    if !expanded.insert(id.to_string()) || active_stack.contains(id) {
        let ref_tag = pal.paint(Palette::DIM, "(ref)");
        let _ = writeln!(out, "{prefix}{branch_painted}{id_painted} {badge_painted} {ref_tag}");
        return;
    }

    let prio_painted = pal.paint(pal.prio_color(rec.priority), rec.priority.as_str());
    let title_clean = sanitize_terminal_text(&rec.title);
    let title_painted = pal.paint(Palette::TEXT, &title_clean);
    let mut extras = Vec::new();
    let (acc_done, acc_total) = acceptance_done_count(rec);
    if acc_total > 0 {
        let c = if acc_done == acc_total {
            Palette::GREEN
        } else {
            Palette::TEAL
        };
        extras.push(pal.paint(c, &format!("[{acc_done}/{acc_total}]")));
    }
    if let Some(ref adr) = rec.adr_ref {
        extras.push(pal.paint(Palette::MAUVE, adr));
    }
    let unmet = find_unmet_deps(all_tasks, &rec.depends_on);
    if !unmet.is_empty() {
        extras.push(pal.paint(Palette::RED, &format!("(needs: {})", unmet.join(", "))));
    }
    if !rec.src_msgs.is_empty() {
        extras.push(pal.paint(Palette::MUTED, &format!("srcs:{}", rec.src_msgs.len())));
    }

    let extra_tail = if extras.is_empty() {
        String::new()
    } else {
        format!("  {}", extras.join(" "))
    };
    let _ = writeln!(
        out,
        "{prefix}{branch_painted}{id_painted} {badge_painted} {prio_painted} {title_painted}{extra_tail}"
    );

    let child_prefix = if is_root {
        prefix.to_string()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}{}  ", pal.paint(Palette::MUTED, "│"))
    };
    if verbose {
        let detail_indent = format!("{child_prefix}  ");
        append_verbose_details(out, rec, all_tasks, now_epoch_s, &detail_indent, pal);
    }

    active_stack.insert(id.to_string());
    if let Some(kids) = children_map.get(id) {
        let count = kids.len();
        for (idx, kid) in kids.iter().enumerate() {
            render_tree_node(
                out,
                kid,
                &child_prefix,
                idx + 1 == count,
                false,
                children_map,
                all_tasks,
                sched,
                now_epoch_s,
                verbose,
                pal,
                expanded,
                active_stack,
            );
        }
    }
    active_stack.remove(id);
}

/// Renders the grouped dependency forest (`tree` / `list --tree`) ordered prerequisite -> dependent,
/// with diamond `(ref)` deduplication and a dedicated `[CYCLES]` group.
pub fn render_tree(
    visible_rows: &[&TaskRecord],
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
    verbose: bool,
    use_color: bool,
) -> String {
    if visible_rows.is_empty() {
        return "TASKS (none)\n".to_string();
    }
    let pal = Palette::new(use_color);
    let sched = pick_next_ready_filtered(all_tasks, now_epoch_s, None);

    let mut by_repo: BTreeMap<String, Vec<&TaskRecord>> = BTreeMap::new();
    let mut cycle_rows: Vec<&TaskRecord> = Vec::new();
    for &rec in visible_rows {
        if sched.cycles.contains(&rec.id) {
            cycle_rows.push(rec);
        } else {
            by_repo
                .entry(normalize_repo(&rec.repo))
                .or_default()
                .push(rec);
        }
    }

    let mut out = String::with_capacity(visible_rows.len() * 140 + 128);
    let mut first_section = true;

    for (norm_repo, group) in &by_repo {
        if !first_section {
            out.push('\n');
        }
        first_section = false;

        let display_repo_raw = group
            .iter()
            .find(|r| !r.repo.is_empty())
            .map(|r| r.repo.as_str())
            .unwrap_or(norm_repo.as_str());
        let display_repo = sanitize_terminal_text(display_repo_raw);
        let wip_tag = if sched.wip_locked_repos.contains(norm_repo) {
            format!(" {}", pal.paint(Palette::YELLOW, "(wip=1 locked)"))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{}{wip_tag}",
            pal.paint_bold(Palette::TEAL, &format!("[{display_repo}]"))
        );

        let group_ids: BTreeSet<&str> = group.iter().map(|r| r.id.as_str()).collect();
        let mut children_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut roots: Vec<&TaskRecord> = Vec::new();

        for &rec in group {
            let in_group_deps: Vec<&str> = rec
                .depends_on
                .iter()
                .map(String::as_str)
                .filter(|d| group_ids.contains(d))
                .collect();
            if in_group_deps.is_empty() {
                roots.push(rec);
            } else {
                for dep in in_group_deps {
                    children_map
                        .entry(dep.to_string())
                        .or_default()
                        .push(rec.id.clone());
                }
            }
        }

        // Deterministic sort on roots and every child list.
        roots.sort_by(|a, b| {
            status_rank(a.status)
                .cmp(&status_rank(b.status))
                .then_with(|| a.priority.rank().cmp(&b.priority.rank()))
                .then_with(|| a.created_ts.cmp(&b.created_ts))
                .then_with(|| a.id.cmp(&b.id))
        });
        for kids in children_map.values_mut() {
            kids.sort_by(|a, b| {
                let ra = all_tasks.get(a);
                let rb = all_tasks.get(b);
                match (ra, rb) {
                    (Some(ta), Some(tb)) => ta
                        .priority
                        .rank()
                        .cmp(&tb.priority.rank())
                        .then_with(|| ta.created_ts.cmp(&tb.created_ts))
                        .then_with(|| a.cmp(b)),
                    _ => a.cmp(b),
                }
            });
            kids.dedup();
        }

        let mut expanded = BTreeSet::new();
        let mut active_stack = BTreeSet::new();
        for root in &roots {
            render_tree_node(
                &mut out,
                &root.id,
                "  ",
                true,
                true,
                &children_map,
                all_tasks,
                &sched,
                now_epoch_s,
                verbose,
                &pal,
                &mut expanded,
                &mut active_stack,
            );
        }
        // Defensive sweep: any node not reached from roots still renders once.
        for &rec in group {
            if !expanded.contains(&rec.id) {
                render_tree_node(
                    &mut out,
                    &rec.id,
                    "  ",
                    true,
                    true,
                    &children_map,
                    all_tasks,
                    &sched,
                    now_epoch_s,
                    verbose,
                    &pal,
                    &mut expanded,
                    &mut active_stack,
                );
            }
        }
    }

    if !cycle_rows.is_empty() {
        if !first_section {
            out.push('\n');
        }
        cycle_rows.sort_by(|a, b| a.id.cmp(&b.id));
        let _ = writeln!(out, "{}", pal.paint_bold(Palette::RED, "[CYCLES]"));
        for rec in &cycle_rows {
            let badge = colorize_derived_badge(&format!("{}:blocked_cycle", rec.status), &pal);
            let id_p = pal.paint(Palette::LAVENDER, &rec.id);
            let deps_p = pal.paint(
                Palette::RED,
                &format!("(cycle: deps={})", rec.depends_on.join(",")),
            );
            let title_clean = sanitize_terminal_text(&rec.title);
            let title_p = pal.paint(Palette::TEXT, &title_clean);
            let _ = writeln!(out, "  {id_p} {badge} {title_p}  {deps_p}");
            if verbose {
                append_verbose_details(&mut out, rec, all_tasks, now_epoch_s, "    ", &pal);
            }
        }
    }

    let _ = writeln!(
        out,
        "{}",
        pal.paint(
            Palette::SUBTEXT,
            &format!(
                "TOTAL {} (repos={} cycles={})",
                visible_rows.len(),
                by_repo.len(),
                cycle_rows.len()
            )
        )
    );
    out
}

/// Renders `tree --json` deterministically.
pub fn render_tree_json(
    visible_rows: &[&TaskRecord],
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
) -> String {
    let sched = pick_next_ready_filtered(all_tasks, now_epoch_s, None);
    let mut by_repo: BTreeMap<String, Vec<&TaskRecord>> = BTreeMap::new();
    let mut cycle_rows: Vec<&TaskRecord> = Vec::new();
    for &rec in visible_rows {
        if sched.cycles.contains(&rec.id) {
            cycle_rows.push(rec);
        } else {
            by_repo
                .entry(normalize_repo(&rec.repo))
                .or_default()
                .push(rec);
        }
    }
    cycle_rows.sort_by(|a, b| a.id.cmp(&b.id));

    let mut out = String::with_capacity(visible_rows.len() * 256 + 128);
    out.push_str("{\"groups\":[");
    for (gi, (norm_repo, group)) in by_repo.iter().enumerate() {
        if gi > 0 {
            out.push(',');
        }
        let group_ids: BTreeSet<&str> = group.iter().map(|r| r.id.as_str()).collect();
        let mut children_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut roots: Vec<&str> = Vec::new();
        for &rec in group {
            let in_group_deps: Vec<&str> = rec
                .depends_on
                .iter()
                .map(String::as_str)
                .filter(|d| group_ids.contains(d))
                .collect();
            if in_group_deps.is_empty() {
                roots.push(rec.id.as_str());
            } else {
                for dep in in_group_deps {
                    children_map.entry(dep).or_default().push(rec.id.as_str());
                }
            }
        }
        roots.sort_unstable();
        for v in children_map.values_mut() {
            v.sort_unstable();
            v.dedup();
        }

        out.push_str("{\"repo\":");
        push_json_str(&mut out, norm_repo);
        out.push_str(",\"wip_locked\":");
        out.push_str(if sched.wip_locked_repos.contains(norm_repo) {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"roots\":[");
        for (ri, r) in roots.iter().enumerate() {
            if ri > 0 {
                out.push(',');
            }
            push_json_str(&mut out, r);
        }
        out.push_str("],\"nodes\":[");
        let mut sorted_group = group.clone();
        sorted_group.sort_by(|a, b| a.id.cmp(&b.id));
        for (ni, rec) in sorted_group.iter().enumerate() {
            if ni > 0 {
                out.push(',');
            }
            let kids = children_map
                .get(rec.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            push_tree_node_json(&mut out, rec, kids, all_tasks, &sched, now_epoch_s);
        }
        out.push_str("]}");
    }
    out.push_str("],\"cycles\":[");
    for (ci, rec) in cycle_rows.iter().enumerate() {
        if ci > 0 {
            out.push(',');
        }
        push_tree_node_json(&mut out, rec, &[], all_tasks, &sched, now_epoch_s);
    }
    let _ = writeln!(out, "],\"total\":{}}}", visible_rows.len());
    out
}

fn push_tree_node_json(
    out: &mut String,
    rec: &TaskRecord,
    children: &[&str],
    all_tasks: &BTreeMap<String, TaskRecord>,
    sched: &TaskSchedulerDecision,
    now_epoch_s: u64,
) {
    let unmet = find_unmet_deps(all_tasks, &rec.depends_on);
    let badge = derived_label(rec, sched, now_epoch_s);
    out.push_str("{\"id\":");
    push_json_str(out, &rec.id);
    out.push_str(",\"title\":");
    push_json_str(out, &rec.title);
    out.push_str(",\"status\":");
    push_json_str(out, rec.status.as_str());
    out.push_str(",\"derived\":");
    push_json_str(out, &badge);
    out.push_str(",\"priority\":");
    push_json_str(out, rec.priority.as_str());
    out.push_str(",\"repo\":");
    push_json_str(out, &rec.repo);
    out.push_str(",\"depends_on\":[");
    push_str_vec_json(out, &rec.depends_on);
    out.push_str("],\"unmet_deps\":[");
    push_str_vec_json(out, &unmet);
    out.push_str("],\"children\":[");
    for (i, c) in children.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, c);
    }
    out.push_str("],\"acceptance\":");
    push_acceptance_json(out, rec);
    out.push_str(",\"adr_ref\":");
    push_opt_str_json(out, rec.adr_ref.as_deref());
    out.push('}');
}

/// Computes sorted list of task IDs whose `depends_on` includes `target_id`.
pub fn reverse_blocks(all_tasks: &BTreeMap<String, TaskRecord>, target_id: &str) -> Vec<String> {
    let mut blocks: Vec<String> = all_tasks
        .values()
        .filter(|t| t.depends_on.iter().any(|d| d == target_id))
        .map(|t| t.id.clone())
        .collect();
    blocks.sort();
    blocks
}

/// Renders the clean aligned key/value dossier for `pure-tasks show <id>`.
pub fn render_show(
    rec: &TaskRecord,
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
    use_color: bool,
) -> String {
    let pal = Palette::new(use_color);
    let sched = pick_next_ready_filtered(all_tasks, now_epoch_s, None);
    let derived = derived_label(rec, &sched, now_epoch_s);
    let ts_ref = if !rec.updated_ts.is_empty() {
        rec.updated_ts.as_str()
    } else {
        rec.created_ts.as_str()
    };
    let age_s = fmt_age(age_hours(ts_ref, now_epoch_s));
    let repo_disp_raw = if rec.repo.is_empty() {
        "_default"
    } else {
        rec.repo.as_str()
    };
    let repo_disp = sanitize_terminal_text(repo_disp_raw);

    let lbl = |name: &str| pal.paint_bold(Palette::SKY, &pad_right(name, 14));
    let mut out = String::with_capacity(512);

    let _ = writeln!(out, "{} {}", lbl("TASK"), pal.paint_bold(Palette::LAVENDER, &rec.id));
    let title_clean = sanitize_terminal_text(&rec.title);
    let _ = writeln!(out, "{} {}", lbl("TITLE"), pal.paint(Palette::TEXT, &title_clean));
    let _ = writeln!(
        out,
        "{} {} (derived: {}) | prio={} | repo={} | age={}",
        lbl("STATUS"),
        pal.paint(pal.status_color(rec.status), rec.status.as_str()),
        derived,
        pal.paint(pal.prio_color(rec.priority), rec.priority.as_str()),
        pal.paint(Palette::TEAL, &repo_disp),
        age_s
    );

    let mut meta_parts = Vec::new();
    if let Some(ref adr) = rec.adr_ref {
        meta_parts.push(format!("adr={}", pal.paint(Palette::MAUVE, adr)));
    }
    meta_parts.push(format!("attempts={}", rec.attempts));
    if let Some(ref owner) = rec.owner {
        let owner_clean = sanitize_terminal_text(owner);
        let lease_s = match rec.lease_until {
            Some(lu) if lu > now_epoch_s => {
                format!("{owner_clean} (until {lu}, {} left)", fmt_duration_short(lu - now_epoch_s))
            }
            Some(lu) => format!("{owner_clean} (until {lu}, expired)"),
            None => owner_clean,
        };
        meta_parts.push(format!("lease={lease_s}"));
    } else if let Some(lu) = rec.lease_until {
        meta_parts.push(format!("lease_until={lu}"));
    } else {
        meta_parts.push("lease=none".to_string());
    }
    if !rec.retry_after_invalid
        && let Some(ra) = rec.retry_after
    {
        let tail = if ra > now_epoch_s {
            format!(" ({} wait)", fmt_duration_short(ra - now_epoch_s))
        } else {
            " (ready)".to_string()
        };
        meta_parts.push(format!("retry_after={ra}{tail}"));
    }
    let _ = writeln!(out, "{} {}", lbl("META"), meta_parts.join(" | "));

    if let Some(ref goal) = rec.goal {
        let _ = writeln!(out, "{} {}", lbl("GOAL"), sanitize_terminal_text(goal));
    }
    if let Some(ref scope) = rec.scope {
        let _ = writeln!(out, "{} {}", lbl("SCOPE"), sanitize_terminal_text(scope));
    }
    if !rec.why.is_empty() {
        let _ = writeln!(out, "{} {}", lbl("WHY"), sanitize_terminal_text(&rec.why));
    }
    if !rec.falsification.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            lbl("FALSIFICATION"),
            sanitize_terminal_text(&rec.falsification)
        );
    }
    if !rec.acceptance.is_empty() {
        let (done, total) = acceptance_done_count(rec);
        let _ = writeln!(out, "{} [{done}/{total}]", lbl("ACCEPT"));
        for (idx, item) in rec.acceptance.iter().enumerate() {
            let mark = if item.done {
                pal.paint(Palette::GREEN, "[x]")
            } else {
                pal.paint(Palette::MUTED, "[ ]")
            };
            let _ = writeln!(
                out,
                "  {}. {mark} {}",
                idx + 1,
                sanitize_terminal_text(&item.text)
            );
        }
    }

    let blocks = reverse_blocks(all_tasks, &rec.id);
    if !rec.depends_on.is_empty() || !blocks.is_empty() {
        let _ = writeln!(out, "{}", pal.paint_bold(Palette::SKY, "DEPS"));
        if !rec.depends_on.is_empty() {
            let dep_strs: Vec<String> = rec
                .depends_on
                .iter()
                .map(|d| match all_tasks.get(d) {
                    Some(dt) => format!("{d} ({})", dt.status),
                    None => format!("{d} (missing)"),
                })
                .collect();
            let _ = writeln!(out, "  depends_on:  {}", dep_strs.join(", "));
        }
        if !blocks.is_empty() {
            let blk_strs: Vec<String> = blocks
                .iter()
                .map(|b| match all_tasks.get(b) {
                    Some(bt) => format!("{b} ({})", bt.status),
                    None => b.clone(),
                })
                .collect();
            let _ = writeln!(out, "  blocks:      {}", blk_strs.join(", "));
        }
    }

    if !rec.src_msgs.is_empty() {
        let _ = writeln!(
            out,
            "{} ({}) {}",
            lbl("SRCS"),
            rec.src_msgs.len(),
            rec.src_msgs.join(", ")
        );
    }
    if !rec.evidence.is_empty() {
        let _ = writeln!(out, "{} {}", lbl("EVIDENCE"), sanitize_terminal_text(&rec.evidence));
    }
    if !rec.rejected.is_empty() {
        let clean_rej: Vec<String> = rec
            .rejected
            .iter()
            .map(|r| sanitize_terminal_text(r))
            .collect();
        let _ = writeln!(
            out,
            "{} ({}) {}",
            lbl("REJECTED"),
            rec.rejected.len(),
            clean_rej.join(" | ")
        );
    }
    if !rec.note.is_empty() {
        let _ = writeln!(out, "{} {}", lbl("NOTE"), sanitize_terminal_text(&rec.note));
    }
    let created_clean = sanitize_terminal_text(&rec.created_ts);
    let updated_clean = sanitize_terminal_text(&rec.updated_ts);
    let _ = writeln!(
        out,
        "{} created={}  updated={}",
        lbl("TIMESTAMPS"),
        if created_clean.is_empty() { "-" } else { created_clean.as_str() },
        if updated_clean.is_empty() { "-" } else { updated_clean.as_str() }
    );
    out
}

pub fn push_str_vec_json(out: &mut String, items: &[String]) {
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
}

pub fn push_opt_str_json(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

pub fn push_opt_u64_json(out: &mut String, val: Option<u64>) {
    match val {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

pub fn push_acceptance_json(out: &mut String, rec: &TaskRecord) {
    out.push('[');
    for (i, item) in rec.acceptance.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"text\":");
        push_json_str(out, &item.text);
        out.push_str(",\"done\":");
        out.push_str(if item.done { "true" } else { "false" });
        out.push('}');
    }
    out.push(']');
}

/// Serializes a task record to JSON with ALL legacy keys PLUS OpenSpec + derived fields.
pub fn push_task_json(
    out: &mut String,
    rec: &TaskRecord,
    all_tasks: &BTreeMap<String, TaskRecord>,
    sched: &TaskSchedulerDecision,
    now_epoch_s: u64,
    include_age: bool,
    include_blocks: bool,
) {
    let unmet = find_unmet_deps(all_tasks, &rec.depends_on);
    let derived = derived_label(rec, sched, now_epoch_s);
    let retry_exposed = if rec.retry_after_invalid {
        None
    } else {
        rec.retry_after
    };
    let lease_exposed = if rec.lease_invalid {
        None
    } else {
        rec.lease_until
    };

    out.push_str("{\"id\":");
    push_json_str(out, &rec.id);
    out.push_str(",\"title\":");
    push_json_str(out, &rec.title);
    out.push_str(",\"status\":");
    push_json_str(out, rec.status.as_str());
    out.push_str(",\"src_msg\":");
    push_json_str(out, &rec.src_msg);
    out.push_str(",\"src_msgs\":[");
    push_str_vec_json(out, &rec.src_msgs);
    out.push_str("],\"repo\":");
    push_json_str(out, &rec.repo);
    out.push_str(",\"priority\":");
    push_json_str(out, rec.priority.as_str());
    out.push_str(",\"depends_on\":[");
    push_str_vec_json(out, &rec.depends_on);
    out.push_str("],\"attempts\":");
    let _ = write!(out, "{}", rec.attempts);
    out.push_str(",\"owner\":");
    push_opt_str_json(out, rec.owner.as_deref());
    out.push_str(",\"lease_until\":");
    push_opt_u64_json(out, lease_exposed);
    out.push_str(",\"retry_after\":");
    push_opt_u64_json(out, retry_exposed);
    out.push_str(",\"evidence\":");
    push_json_str(out, &rec.evidence);
    out.push_str(",\"note\":");
    push_json_str(out, &rec.note);
    out.push_str(",\"why\":");
    push_json_str(out, &rec.why);
    out.push_str(",\"falsification\":");
    push_json_str(out, &rec.falsification);
    out.push_str(",\"rejected\":[");
    push_str_vec_json(out, &rec.rejected);
    out.push_str("],\"created_ts\":");
    push_json_str(out, &rec.created_ts);
    out.push_str(",\"updated_ts\":");
    push_json_str(out, &rec.updated_ts);
    if include_age {
        let ts_ref = if !rec.updated_ts.is_empty() {
            rec.updated_ts.as_str()
        } else {
            rec.created_ts.as_str()
        };
        out.push_str(",\"age_hours\":");
        match age_hours(ts_ref, now_epoch_s) {
            Some(ah) => {
                let r = round2(ah);
                let _ = write!(out, "{r}");
            }
            None => out.push_str("null"),
        }
    }
    out.push_str(",\"goal\":");
    push_opt_str_json(out, rec.goal.as_deref());
    out.push_str(",\"scope\":");
    push_opt_str_json(out, rec.scope.as_deref());
    out.push_str(",\"acceptance\":");
    push_acceptance_json(out, rec);
    out.push_str(",\"adr_ref\":");
    push_opt_str_json(out, rec.adr_ref.as_deref());
    out.push_str(",\"derived\":");
    push_json_str(out, &derived);
    out.push_str(",\"unmet_deps\":[");
    push_str_vec_json(out, &unmet);
    out.push(']');
    if include_blocks {
        let blocks = reverse_blocks(all_tasks, &rec.id);
        out.push_str(",\"blocks\":[");
        push_str_vec_json(out, &blocks);
        out.push(']');
    }
    out.push('}');
}

pub fn render_list_json(
    rows: &[&TaskRecord],
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
) -> String {
    let sched = pick_next_ready_filtered(all_tasks, now_epoch_s, None);
    let mut out = String::with_capacity(rows.len() * 384 + 16);
    out.push('[');
    for (i, rec) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_task_json(&mut out, rec, all_tasks, &sched, now_epoch_s, true, false);
    }
    out.push_str("]\n");
    out
}

pub fn render_show_json(
    rec: &TaskRecord,
    all_tasks: &BTreeMap<String, TaskRecord>,
    now_epoch_s: u64,
) -> String {
    let sched = pick_next_ready_filtered(all_tasks, now_epoch_s, None);
    let mut out = String::with_capacity(512);
    push_task_json(&mut out, rec, all_tasks, &sched, now_epoch_s, true, true);
    out.push('\n');
    out
}
