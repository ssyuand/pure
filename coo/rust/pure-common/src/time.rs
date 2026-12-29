//! Shared UTC / Asia-Taipei time formatting and ISO-8601 parsing helpers.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ts() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

pub fn now_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_i = m as u64;
    let doy = (153 * (if m_i > 2 { m_i - 3 } else { m_i + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

pub fn utc_now_iso(ts: f64) -> String {
    let secs = ts.floor() as i64;
    let micros = ((ts - ts.floor()) * 1_000_000.0).round() as i64;
    let (secs, micros) = if micros >= 1_000_000 { (secs + 1, micros - 1_000_000) } else if micros < 0 { (secs - 1, micros + 1_000_000) } else { (secs, micros) };
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}+00:00", sod / 3600, (sod % 3600) / 60, sod % 60)
}

pub fn format_taipei_iso(ts: f64) -> (String, u32) {
    let tpe_secs = ts.floor() as i64 + 8 * 3600;
    let (y, m, d) = civil_from_days(tpe_secs.div_euclid(86_400));
    let sod = tpe_secs.rem_euclid(86_400);
    let hh = (sod / 3600) as u32;
    (format!("{y:04}-{m:02}-{d:02}T{hh:02}:{:02}:{:02}+08:00", (sod % 3600) / 60, sod % 60), hh)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_digits(b: &[u8]) -> Option<i64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0i64;
    for &ch in b {
        acc = acc.checked_mul(10)?.checked_add((ch - b'0') as i64)?;
    }
    Some(acc)
}

pub fn parse_iso_date_days(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' { return None; }
    let y = parse_ascii_digits(&b[..4])?;
    let m = parse_ascii_digits(&b[5..7])? as u32;
    let d = parse_ascii_digits(&b[8..10])? as u32;
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) { return None; }
    let days = days_from_civil(y, m, d);
    if civil_from_days(days) != (y, m, d) { return None; }
    Some(days)
}

pub fn parse_iso_epoch(ts: &str) -> Option<f64> {
    let s = ts.trim();
    let b = s.as_bytes();
    if b.len() < 19 { return None; }
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' { return None; }
    let y = parse_ascii_digits(&b[0..4])?;
    let mo = parse_ascii_digits(&b[5..7])? as u32;
    let d = parse_ascii_digits(&b[8..10])? as u32;
    let hh = parse_ascii_digits(&b[11..13])?;
    let mm = parse_ascii_digits(&b[14..16])?;
    let ss = parse_ascii_digits(&b[17..19])?;
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=59).contains(&ss) {
        return None;
    }
    let mut idx = 19usize;
    let mut frac = 0.0f64;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1; let fs = idx;
        while idx < b.len() && b[idx].is_ascii_digit() { idx += 1; }
        if idx == fs { return None; }
        frac = format!("0.{}", &s[fs..idx]).parse::<f64>().unwrap_or(0.0);
    }
    let mut tz_off = 0i64;
    if idx < b.len() {
        let rest = &b[idx..];
        if rest == b"Z" || rest == b"z" {
            tz_off = 0;
        } else if rest.starts_with(b"+") || rest.starts_with(b"-") {
            let sign = if rest[0] == b'-' { -1i64 } else { 1i64 };
            let (th, tm): (i64, i64) = if rest.len() == 6 && rest[3] == b':' {
                (parse_ascii_digits(&rest[1..3])?, parse_ascii_digits(&rest[4..6])?)
            } else if rest.len() == 5 {
                (parse_ascii_digits(&rest[1..3])?, parse_ascii_digits(&rest[3..5])?)
            } else {
                return None;
            };
            if !(0..=23).contains(&th) || !(0..=59).contains(&tm) {
                return None;
            }
            tz_off = sign * (th * 3600 + tm * 60);
        } else {
            return None;
        }
    }
    Some((days_from_civil(y, mo, d) * 86_400 + hh * 3600 + mm * 60 + ss - tz_off) as f64 + frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_iso_epoch_offsets_bounds_and_utf8_safety() {
        let utc = parse_iso_epoch("2026-12-28T11:00:00Z").unwrap();
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+08:00"), Some(utc));
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+0800"), Some(utc));
        assert_eq!(parse_iso_epoch("2026-12-28T05:30:00-0530"), Some(utc));
        assert_eq!(parse_iso_epoch("2026-12-28t11:00:00.5z"), Some(utc + 0.5));
        assert_eq!(parse_iso_epoch("2026-12-28 11:00:00"), Some(utc));

        // Invalid dates, times, and timezone offsets must return None.
        assert_eq!(parse_iso_epoch("2026-99-99T99:99:99+99:99"), None);
        assert_eq!(parse_iso_epoch("2026-02-29T00:00:00Z"), None);
        assert!(parse_iso_epoch("2024-02-29T00:00:00Z").is_some());
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+2500"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+0860"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00BOGUS"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T19:00:00+08:00:00"), None);

        // Multi-byte UTF-8 input must not panic.
        assert_eq!(parse_iso_epoch("中a-12-31T00:00:00Z"), None);
        assert_eq!(parse_iso_epoch("2026-12-28T11:00:00+中文"), None);
        assert_eq!(parse_iso_date_days("中a-12-31"), None);
    }
}
