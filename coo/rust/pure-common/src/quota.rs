//! Canonical `agy usage` quota parser and Taipei (`+08:00`) reset-time formatter.
//!
//! Shared SSOT across `pure-discord` and `pure-hub` so both writers produce the exact same
//! `~/.local/state/tmux-ai/agy-usage-cache.txt` format (preserving Taipei reset times).

use crate::time::{civil_from_days, parse_iso_date_days};

const TAIPEI_OFFSET_SECS: i64 = 8 * 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaBucket {
    pub pct: String,
    pub reset: Option<String>,
}

impl QuotaBucket {
    pub fn format_display(&self) -> String {
        match &self.reset {
            Some(r) => format!("{} ({r}重置)", self.pct),
            None => self.pct.clone(),
        }
    }
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn first_valid_percent_with_tail(line: &str) -> Option<(String, &str)> {
    let b = line.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'%' {
            let mut s = i;
            while s > 0 && b[s - 1].is_ascii_digit() {
                s -= 1;
            }
            if s == i {
                continue;
            }
            let prev_bad = s > 0
                && matches!(
                    b[s - 1],
                    b'-' | b'+' | b'.' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'
                );
            let next_bad = i + 1 < b.len() && b[i + 1].is_ascii_alphanumeric();
            if prev_bad || next_bad {
                continue;
            }
            if let Ok(num_s) = std::str::from_utf8(&b[s..i])
                && let Ok(val) = num_s.parse::<u16>()
                && val <= 100
            {
                return Some((format!("{val}%"), &line[i + 1..]));
            }
        }
    }
    None
}

fn parse_2digits(b: &[u8]) -> Option<u8> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }
    Some((b[0] - b'0') * 10 + (b[1] - b'0'))
}

fn parse_tz_offset(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let sign = match *b.first()? {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let (th, tm) = if b.len() == 6 && b[3] == b':' {
        (parse_2digits(&b[1..3])?, parse_2digits(&b[4..6])?)
    } else if b.len() == 5 {
        (parse_2digits(&b[1..3])?, parse_2digits(&b[3..5])?)
    } else {
        return None;
    };
    if th > 23 || tm > 59 {
        return None;
    }
    Some(sign * (i64::from(th) * 3600 + i64::from(tm) * 60))
}

/// Parses a trailing `agy usage` reset timestamp into compact Taipei (`+08:00`) `M/D HH:MM` form.
/// Supports RFC3339 (`2027-01-03T14:08:18Z`, `±HH:MM`, `±HHMM`, optional fractional seconds) and
/// Taipei local wall time (`2027-01-03 22:08 CST`, `2027-01-03 22:08[:SS]`, or `UTC`/`GMT`/`±HH:MM`).
/// Strictly rejects invalid calendar dates/times, unknown timezone tokens, Unicode whitespace,
/// control characters, and trailing garbage/secrets.
pub fn parse_reset_time_taipei(tail: &str) -> Option<String> {
    // Only strip ASCII horizontal space/tab and trailing CR; reject \n, \x0b, \x0c, NBSP, U+3000, etc.
    let trimmed = tail.trim_matches([' ', '\t', '\r']);
    if !trimmed.is_ascii() || !(16..=64).contains(&trimmed.len()) {
        return None;
    }
    let b = trimmed.as_bytes();
    let days = parse_iso_date_days(&trimmed[0..10])?;
    if days < 0 {
        return None;
    }
    let is_iso_t = matches!(b[10], b'T' | b't');
    if !is_iso_t && b[10] != b' ' {
        return None;
    }
    if b[13] != b':' {
        return None;
    }
    let hh = parse_2digits(&b[11..13])?;
    let mm = parse_2digits(&b[14..16])?;
    if hh > 23 || mm > 59 {
        return None;
    }
    let mut idx = 16usize;
    let ss = if idx < b.len() && b[idx] == b':' {
        if idx + 3 > b.len() {
            return None;
        }
        let sec = parse_2digits(&b[idx + 1..idx + 3])?;
        if sec > 59 {
            return None;
        }
        idx += 3;
        if idx < b.len() && b[idx] == b'.' {
            idx += 1;
            let frac_start = idx;
            while idx < b.len() && b[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == frac_start {
                return None;
            }
        }
        sec
    } else {
        0
    };

    let rest = &trimmed[idx..];
    let tz_off = if rest.is_empty() {
        if is_iso_t {
            return None;
        }
        TAIPEI_OFFSET_SECS
    } else if rest == "Z" || rest == "z" {
        0
    } else if rest.starts_with('+') || rest.starts_with('-') {
        parse_tz_offset(rest)?
    } else if !is_iso_t && (rest.starts_with(' ') || rest.starts_with('\t')) {
        let tz_tok = rest.trim_start_matches([' ', '\t']);
        if tz_tok.is_empty() || tz_tok.bytes().any(|c| !c.is_ascii_graphic()) {
            return None;
        }
        match tz_tok {
            "CST" | "TPE" | "Asia/Taipei" => TAIPEI_OFFSET_SECS,
            "UTC" | "GMT" | "Z" => 0,
            other => parse_tz_offset(other)?,
        }
    } else {
        return None;
    };

    let utc_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss))?
        .checked_sub(tz_off)?;
    let tpe_secs = utc_secs.checked_add(TAIPEI_OFFSET_SECS)?;
    let (_, mo, d) = civil_from_days(tpe_secs.div_euclid(86_400));
    let sod = tpe_secs.rem_euclid(86_400);
    let tpe_hh = sod / 3600;
    let tpe_mm = (sod % 3600) / 60;
    Some(format!("{mo}/{d} {tpe_hh:02}:{tpe_mm:02}"))
}

fn format_pair_label(
    label: &str,
    h5: &Option<QuotaBucket>,
    wk: &Option<QuotaBucket>,
    collapse: bool,
) -> Option<String> {
    if h5.is_none() && wk.is_none() {
        return None;
    }
    if collapse
        && let Some(v5) = h5
        && h5 == wk
    {
        return Some(format!("{label} {}", v5.format_display()));
    }
    let mut sub = Vec::new();
    if let Some(v) = h5 {
        sub.push(format!("5h {}", v.format_display()));
    }
    if let Some(v) = wk {
        sub.push(format!("7d {}", v.format_display()));
    }
    Some(format!("{label} {}", sub.join(" · ")))
}

/// Parses `agy usage` output (ANSI-stripped) into the canonical single-line summary stored
/// in `agy-usage-cache.txt`, returning `None` if no valid `0..=100%` metric is found.
pub fn parse_quota_summary(raw: &str) -> Option<String> {
    let clean = strip_ansi(raw);
    let mut g5: Option<QuotaBucket> = None;
    let mut gw: Option<QuotaBucket> = None;
    let mut cb5: Option<QuotaBucket> = None;
    let mut cbw: Option<QuotaBucket> = None;
    let mut c5: Option<QuotaBucket> = None;
    let mut cw: Option<QuotaBucket> = None;
    let mut p5: Option<QuotaBucket> = None;
    let mut pw: Option<QuotaBucket> = None;
    for ln in clean.lines() {
        let is_5h = ln.contains("Five Hour");
        let is_wk = ln.contains("Weekly");
        if !is_5h && !is_wk {
            continue;
        }
        let Some((pct, tail)) = first_valid_percent_with_tail(ln) else {
            continue;
        };
        let bucket = QuotaBucket {
            pct,
            reset: parse_reset_time_taipei(tail),
        };
        let has_gemini = ln.contains("Gemini");
        let has_claude = ln.contains("Claude");
        let has_gpt = ln.contains("GPT");
        if has_gemini {
            if is_5h {
                g5 = Some(bucket);
            } else {
                gw = Some(bucket);
            }
        } else if has_claude && has_gpt {
            if is_5h {
                cb5 = Some(bucket);
            } else {
                cbw = Some(bucket);
            }
        } else if has_claude {
            if is_5h {
                c5 = Some(bucket);
            } else {
                cw = Some(bucket);
            }
        } else if has_gpt {
            if is_5h {
                p5 = Some(bucket);
            } else {
                pw = Some(bucket);
            }
        }
    }
    let mut parts = Vec::new();
    if let Some(g) = format_pair_label("Gemini", &g5, &gw, false) {
        parts.push(g);
    }
    let has_comb = cb5.is_some() || cbw.is_some();
    let has_claude_only = c5.is_some() || cw.is_some();
    let has_gpt_only = p5.is_some() || pw.is_some();
    if !has_comb && has_claude_only && has_gpt_only && (c5 != p5 || cw != pw) {
        if let Some(c) = format_pair_label("Claude", &c5, &cw, true) {
            parts.push(c);
        }
        if let Some(p) = format_pair_label("GPT", &p5, &pw, true) {
            parts.push(p);
        }
    } else {
        let m5 = cb5.or(c5).or(p5);
        let mw = cbw.or(cw).or(pw);
        if let Some(cg) = format_pair_label("Claude/GPT", &m5, &mw, true) {
            parts.push(cg);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("  │  "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reset_time_taipei_converts_utc_offsets_century_leaps_and_wall_time() {
        // RFC3339 UTC -> Taipei (+08:00), including midnight/year/leap-year rollovers.
        assert_eq!(
            parse_reset_time_taipei("\t2027-01-03T14:08:18Z").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("  2027-01-02T15:32:03Z\r").as_deref(),
            Some("1/2 23:32")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-02T15:47:16Z").as_deref(),
            Some("1/2 23:47")
        );
        assert_eq!(
            parse_reset_time_taipei("2026-12-31T16:05:00Z").as_deref(),
            Some("1/1 00:05")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-02-28T20:15:00Z").as_deref(),
            Some("3/1 04:15")
        );
        assert_eq!(
            parse_reset_time_taipei("2028-02-28T20:15:00Z").as_deref(),
            Some("2/29 04:15")
        );

        // Century & regular leap years.
        assert_eq!(
            parse_reset_time_taipei("2000-02-29T00:00:00Z").as_deref(),
            Some("2/29 08:00")
        );
        assert_eq!(
            parse_reset_time_taipei("2024-02-29T00:00:00Z").as_deref(),
            Some("2/29 08:00")
        );
        assert_eq!(parse_reset_time_taipei("2100-02-29T00:00:00Z"), None);

        // Extreme year boundary (no panic or integer overflow).
        assert_eq!(
            parse_reset_time_taipei("9999-12-31T16:00:00Z").as_deref(),
            Some("1/1 00:00")
        );

        // Fractional seconds & timezone offsets.
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T14:08:18.1Z").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T14:08:18.123456789Z").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03t14:08:18.999z").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T14:08:18+00:00").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T14:08:18-00:00").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T20:08:18+14:00").as_deref(),
            Some("1/3 14:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T02:08:18-12:00").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T22:08:18+0800").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03T09:08:18-0500").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-01T00:30:00+09:00").as_deref(),
            Some("12/31 23:30")
        );

        // Local Taipei wall time & space-separated timezone tokens.
        assert_eq!(
            parse_reset_time_taipei("   2027-01-03 22:08 CST").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03 22:08").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03 22:08:59 TPE").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03 14:08 UTC").as_deref(),
            Some("1/3 22:08")
        );
        assert_eq!(
            parse_reset_time_taipei("2027-01-03 09:08 -05:00").as_deref(),
            Some("1/3 22:08")
        );
    }

    #[test]
    fn parse_reset_time_taipei_rejects_invalid_dates_control_unicode_ws_urls_and_secrets() {
        for bad in [
            "",
            "   ",
            "2027-02-30 99:99",
            "2027-02-29 12:00 CST",
            "2100-02-29 12:00 CST",
            "2027-04-31 12:00 CST",
            "2027-13-01 12:00",
            "2027-01-00 12:00",
            "2027-01-03 24:00",
            "2027-01-03 12:60",
            "2027-01-03T14:08:60Z",
            "2027-01-03T14:08:18",
            "2027-01-03T14:08:18+24:00",
            "2027-01-03T14:08:18+25:00",
            "2027-01-03T14:08:18+08:60",
            "2027-01-03T14:08:18.abcZ",
            "2027-01-03T14:08:18.Z",
            "2027-01-03T14:08:18.",
            "2027-01-03 22:08 BOGUS",
            "2027-01-03 22:08 CST extra",
            "2027-01-03T14:08:18Z extra",
            "2027-01-03T14:08:18Z https://example.com",
            "2027-01-03 22:08 CST https://example.com",
            "0000-01-01T00:00:00Z",
            "2027-01-03 22:08 中文",
            "\x1b[32m2027-01-03T14:08:18Z",
            "\x002027-01-03T14:08:18Z",
            "2027-01-03T14:08:18Z\x00",
            "\x0b2027-01-03T14:08:18Z",
            "2027-01-03T14:08:18Z\x0b",
            "\x0c2027-01-03T14:08:18Z",
            "\n2027-01-03T14:08:18Z",
            "2027-01-03T14:08:18Z\n",
            "\u{00a0}2027-01-03T14:08:18Z",
            "\u{3000}2027-01-03 22:08 CST",
        ] {
            assert_eq!(
                parse_reset_time_taipei(bad),
                None,
                "expected None for {bad:?}"
            );
        }
        let fake_sk = ["sk", "-agy0123456789abcdef0123"].concat();
        assert_eq!(parse_reset_time_taipei(&fake_sk), None);
    }

    #[test]
    fn parse_quota_summary_unifies_piped_tty_and_legacy_outputs() {
        let piped = [
            "Gemini Models\tWeekly Limit Remaining\t61%\t2027-01-03T14:08:18Z",
            "Gemini Models\tFive Hour Limit Remaining\t54%\t2027-01-02T15:32:03Z",
            "Claude and GPT models\tWeekly Limit Remaining\t78%\t2027-01-02T15:47:16Z",
            "Claude and GPT models\tFive Hour Limit Remaining\t100%\t",
        ]
        .join("\n");
        let tty = [
            "Quota:",
            "Gemini Models          Weekly Limit Remaining     61%   2027-01-03 22:08 CST",
            "Gemini Models          Five Hour Limit Remaining  54%   2027-01-02 23:32 CST",
            "Claude and GPT models  Weekly Limit Remaining     78%   2027-01-02 23:47 CST",
            "Claude and GPT models  Five Hour Limit Remaining  100%  ",
        ]
        .join("\n");
        let expected = "Gemini 5h 54% (1/2 23:32重置) · 7d 61% (1/3 22:08重置)  │  Claude/GPT 5h 100% · 7d 78% (1/2 23:47重置)";
        assert_eq!(parse_quota_summary(&piped).as_deref(), Some(expected));
        assert_eq!(parse_quota_summary(&tty).as_deref(), Some(expected));
        assert_eq!(parse_quota_summary("Gemini Five Hour 150%\n"), None);
    }
}
