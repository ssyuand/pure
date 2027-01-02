//! Zero-dependency secret, credential, webhook, and private/CGNAT IP hygiene scanner for `pure-adr`.
//!
//! Enforces 18 deterministic patterns (the 17 `pure hygiene` categories: RFC1918/CGNAT IPv4,
//! GitHub/AWS/Google/AI Studio/Slack/Discord/OpenAI-Anthropic/Resend/Bearer tokens, PEM private
//! keys, Discord webhooks, debug probe tags, PUA glyphs — plus Slack webhook URLs).
//! Returns only pattern labels (never echoes leaked secret values in diagnostics).

use std::collections::BTreeSet;

fn is_ipv4_left_bound(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || (!bytes[pos - 1].is_ascii_digit() && bytes[pos - 1] != b'.')
}

fn is_ipv4_right_bound(bytes: &[u8], end: usize) -> bool {
    end == bytes.len() || !bytes[end].is_ascii_digit()
}

fn match_octet_then_end(bytes: &[u8], pos: usize, trailing_dot: bool) -> Option<usize> {
    let mut n = 0usize;
    while n < 3 && pos + n < bytes.len() && bytes[pos + n].is_ascii_digit() {
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let val = std::str::from_utf8(&bytes[pos..pos + n]).ok()?.parse::<u16>().ok()?;
    if val > 255 {
        return None;
    }
    let end = pos + n;
    if trailing_dot {
        if end < bytes.len() && bytes[end] == b'.' {
            Some(end + 1)
        } else {
            None
        }
    } else if is_ipv4_right_bound(bytes, end) {
        Some(end)
    } else {
        None
    }
}

fn count_while(bytes: &[u8], start: usize, pred: fn(u8) -> bool) -> usize {
    let mut n = 0usize;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_upper_or_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn is_url_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_alnum_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_bearer_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn match_private_192_168(line: &[u8]) -> bool {
    let prefix = ["192", ".168", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 3 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if is_ipv4_left_bound(line, i)
            && line[i..].starts_with(pb)
            && let Some(p1) = match_octet_then_end(line, i + pb.len(), true)
            && match_octet_then_end(line, p1, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_private_10(line: &[u8]) -> bool {
    let prefix = ["10", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 5 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if is_ipv4_left_bound(line, i)
            && line[i..].starts_with(pb)
            && let Some(p1) = match_octet_then_end(line, i + pb.len(), true)
            && let Some(p2) = match_octet_then_end(line, p1, true)
            && match_octet_then_end(line, p2, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_private_172_16(line: &[u8]) -> bool {
    let prefix = ["172", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 6 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if !is_ipv4_left_bound(line, i) || !line[i..].starts_with(pb) {
            continue;
        }
        let s = i + pb.len();
        if s + 3 > line.len() || line[s + 2] != b'.' {
            continue;
        }
        let d1 = line[s];
        let d2 = line[s + 1];
        let in_range = (d1 == b'1' && (b'6'..=b'9').contains(&d2))
            || (d1 == b'2' && d2.is_ascii_digit())
            || (d1 == b'3' && (d2 == b'0' || d2 == b'1'));
        if !in_range {
            continue;
        }
        if let Some(p1) = match_octet_then_end(line, s + 3, true)
            && match_octet_then_end(line, p1, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_cgnat_100_64(line: &[u8]) -> bool {
    let prefix = ["100", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 6 {
        return false;
    }
    for i in 0..=line.len() - pb.len() {
        if !is_ipv4_left_bound(line, i) || !line[i..].starts_with(pb) {
            continue;
        }
        let s = i + pb.len();
        let o2_len = count_while(line, s, |b| b.is_ascii_digit());
        if o2_len == 0 || o2_len > 3 || s + o2_len >= line.len() || line[s + o2_len] != b'.' {
            continue;
        }
        let Ok(o2_str) = std::str::from_utf8(&line[s..s + o2_len]) else {
            continue;
        };
        let Ok(o2) = o2_str.parse::<u16>() else {
            continue;
        };
        if !(64..=127).contains(&o2) {
            continue;
        }
        if let Some(p1) = match_octet_then_end(line, s + o2_len + 1, true)
            && match_octet_then_end(line, p1, false).is_some()
        {
            return true;
        }
    }
    false
}

fn match_github_token(line: &[u8]) -> bool {
    let classic = [
        ["ghp", "_"].concat(),
        ["gho", "_"].concat(),
        ["ghu", "_"].concat(),
        ["ghs", "_"].concat(),
        ["ghr", "_"].concat(),
    ];
    let pat = ["github_", "pat_"].concat();
    let pat_b = pat.as_bytes();
    for i in 0..line.len() {
        let tail = &line[i..];
        for p in &classic {
            let pb = p.as_bytes();
            if tail.starts_with(pb) && count_while(tail, pb.len(), is_alnum) >= 16 {
                return true;
            }
        }
        if tail.starts_with(pat_b) && count_while(tail, pat_b.len(), is_alnum_underscore) >= 16 {
            return true;
        }
    }
    false
}

fn match_aws_key(line: &[u8]) -> bool {
    let prefix = ["AK", "IA"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 16 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 16 {
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_upper_or_digit) >= 16 {
            return true;
        }
    }
    false
}

fn match_google_api_key(line: &[u8]) -> bool {
    let prefix = ["AI", "za"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 20 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 20 {
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_url_token_char) >= 20 {
            return true;
        }
    }
    false
}

fn match_google_ai_studio_key(line: &[u8]) -> bool {
    let prefix = ["AQ", "."].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 16 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 16 {
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_url_token_char) >= 16 {
            return true;
        }
    }
    false
}

fn match_slack_token(line: &[u8]) -> bool {
    let prefix = ["xo", "x"].concat();
    let pb = prefix.as_bytes();
    if line.len() < 15 {
        return false;
    }
    for i in 0..=line.len() - 15 {
        if line[i..].starts_with(pb)
            && matches!(line[i + 3], b'b' | b'a' | b'p' | b'r' | b's')
            && line[i + 4] == b'-'
            && count_while(&line[i..], 5, is_alnum_dash) >= 10
        {
            return true;
        }
    }
    false
}

fn match_discord_token(line: &[u8]) -> bool {
    let min_len = 1 + 23 + 1 + 6 + 1 + 27;
    if line.len() < min_len {
        return false;
    }
    for i in 0..=line.len() - min_len {
        if !matches!(line[i], b'M'..=b'O') {
            continue;
        }
        let seg1_len = count_while(line, i + 1, is_url_token_char);
        if seg1_len < 23 {
            continue;
        }
        let max_n = seg1_len.min(25);
        for n in 23..=max_n {
            let dot1 = i + 1 + n;
            if dot1 >= line.len() || line[dot1] != b'.' {
                continue;
            }
            let dot2 = dot1 + 1 + 6;
            if dot2 >= line.len() || line[dot2] != b'.' {
                continue;
            }
            if count_while(line, dot1 + 1, is_url_token_char) < 6 {
                continue;
            }
            if count_while(line, dot2 + 1, is_url_token_char) >= 27 {
                return true;
            }
        }
    }
    false
}

fn match_private_key_block(line: &[u8]) -> bool {
    let head = ["-----", "BEGIN "].concat();
    let tail = ["PRIVATE ", "KEY-----"].concat();
    let hb = head.as_bytes();
    let tb = tail.as_bytes();
    if line.len() < hb.len() + tb.len() {
        return false;
    }
    for i in 0..=line.len() - hb.len() {
        if !line[i..].starts_with(hb) {
            continue;
        }
        let after = &line[i + hb.len()..];
        if after.starts_with(tb) {
            return true;
        }
        let mut k = 0usize;
        while k < after.len() && after[k].is_ascii_uppercase() {
            k += 1;
        }
        if k > 0 && k < after.len() && after[k] == b' ' && after[k + 1..].starts_with(tb) {
            return true;
        }
    }
    false
}

fn match_debug_probe_tag(line: &[u8]) -> bool {
    let needle = ["[DEBUG", "-"].concat();
    let nb = needle.as_bytes();
    line.windows(nb.len()).any(|w| w == nb)
}

fn match_sk_api_key(line: &[u8]) -> bool {
    let prefix = ["sk", "-"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 16 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 16 {
        if i > 0 && is_url_token_char(line[i - 1]) {
            continue;
        }
        if line[i..].starts_with(pb) && count_while(&line[i..], pb.len(), is_url_token_char) >= 16 {
            return true;
        }
    }
    false
}

fn match_bearer_token(line: &[u8]) -> bool {
    let prefix = ["bear", "er "].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 20 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 20 {
        if i > 0 && is_alnum_underscore(line[i - 1]) {
            continue;
        }
        if line[i..i + pb.len()].eq_ignore_ascii_case(pb)
            && count_while(&line[i..], pb.len(), is_bearer_token_char) >= 20
        {
            return true;
        }
    }
    false
}

fn match_slack_webhook(line: &[u8]) -> bool {
    let prefix = ["hooks.", "slack.com/", "services/"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 9 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 9 {
        if line[i..i + pb.len()].eq_ignore_ascii_case(pb) {
            let tail_len = count_while(line, i + pb.len(), |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-')
            });
            if tail_len >= 9 {
                return true;
            }
        }
    }
    false
}

fn match_discord_webhook(line: &[u8]) -> bool {
    let p1 = ["discord", ".com/api/", "webhooks/"].concat();
    let p2 = ["discordapp", ".com/api/", "webhooks/"].concat();
    for pat in [p1.as_bytes(), p2.as_bytes()] {
        if line.len() < pat.len() + 3 {
            continue;
        }
        for i in 0..=line.len() - pat.len() {
            if !line[i..].starts_with(pat) {
                continue;
            }
            let d_start = i + pat.len();
            let d_len = count_while(line, d_start, |b| b.is_ascii_digit());
            if d_len == 0 {
                continue;
            }
            let slash = d_start + d_len;
            if slash < line.len()
                && line[slash] == b'/'
                && count_while(line, slash + 1, is_url_token_char) >= 1
            {
                return true;
            }
        }
    }
    false
}

fn match_resend_api_key(line: &[u8]) -> bool {
    let prefix = ["re", "_"].concat();
    let pb = prefix.as_bytes();
    if line.len() < pb.len() + 20 {
        return false;
    }
    for i in 0..=line.len() - pb.len() - 20 {
        if i > 0 && is_alnum_underscore(line[i - 1]) {
            continue;
        }
        if !line[i..].starts_with(pb) {
            continue;
        }
        let body = i + pb.len();
        let seg1 = count_while(line, body, is_alnum);
        if seg1 >= 20 {
            let end = body + seg1;
            if end == line.len() || !is_alnum_underscore(line[end]) {
                return true;
            }
        }
        if seg1 == 8 && body + 8 < line.len() && line[body + 8] == b'_' {
            let seg2_start = body + 9;
            let seg2 = count_while(line, seg2_start, is_alnum);
            if seg2 >= 20 {
                let end = seg2_start + seg2;
                if end == line.len() || !is_alnum_underscore(line[end]) {
                    return true;
                }
            }
        }
    }
    false
}

fn match_pua_glyph(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    s.chars().any(|c| (0xE000..=0xF8FF).contains(&(c as u32)))
}

type HygieneRule = (&'static str, fn(&[u8]) -> bool);

const RULES: [HygieneRule; 18] = [
    ("private IPv4 192.168/16", match_private_192_168),
    ("private IPv4 10/8", match_private_10),
    ("private IPv4 172.16/12", match_private_172_16),
    ("CGNAT IPv4 100.64/10", match_cgnat_100_64),
    ("GitHub token", match_github_token),
    ("AWS access key", match_aws_key),
    ("Google API key", match_google_api_key),
    ("Google AI Studio key", match_google_ai_studio_key),
    ("Slack token", match_slack_token),
    ("Discord bot token", match_discord_token),
    ("private key block", match_private_key_block),
    ("debug probe tag", match_debug_probe_tag),
    ("OpenAI/Anthropic API key", match_sk_api_key),
    ("Bearer token", match_bearer_token),
    ("Discord webhook URL", match_discord_webhook),
    ("Slack webhook URL", match_slack_webhook),
    ("Resend API key", match_resend_api_key),
    ("unverified PUA glyph", match_pua_glyph),
];

/// Scan text for secret tokens, private/CGNAT IPv4 addresses, debug tags, or PUA glyphs.
/// Returns sorted unique violation category labels (never leaks raw input).
pub fn scan_text(text: &str) -> Vec<&'static str> {
    let mut hits = BTreeSet::new();
    for line in text.lines() {
        let bytes = line.as_bytes();
        for (label, matcher) in RULES {
            if matcher(bytes) {
                hits.insert(label);
            }
        }
    }
    hits.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hygiene_detects_secrets_and_private_ips_without_false_positives() {
        assert!(scan_text("Use deterministic flock + atomic rename under docs/adr/.").is_empty());
        assert!(scan_text("RFC 8259 JSON parser v1.0.0 with 2027-01-02").is_empty());
        // Public documentation IP (RFC 5737) and loopback are not private RFC1918/CGNAT ranges
        assert!(scan_text("127.0.0.1 and 203.0.113.5").is_empty());

        let ip_priv = ["192", ".168", ".1.42"].concat();
        assert_eq!(scan_text(&ip_priv), vec!["private IPv4 192.168/16"]);

        let ip_10 = ["10", ".0.0.1"].concat();
        assert_eq!(scan_text(&ip_10), vec!["private IPv4 10/8"]);

        let ip_172 = ["172", ".20.5.9"].concat();
        assert_eq!(scan_text(&ip_172), vec!["private IPv4 172.16/12"]);

        let ip_cgnat = ["100", ".64.12.34"].concat();
        assert_eq!(scan_text(&ip_cgnat), vec!["CGNAT IPv4 100.64/10"]);

        let gh = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
        assert_eq!(scan_text(&gh), vec!["GitHub token"]);

        let aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        assert_eq!(scan_text(&aws), vec!["AWS access key"]);

        let pem = ["-----", "BEGIN RSA ", "PRIVATE ", "KEY-----"].concat();
        assert_eq!(scan_text(&pem), vec!["private key block"]);

        let bearer_low = ["bear", "er ", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"].concat();
        assert_eq!(scan_text(&bearer_low), vec!["Bearer token"]);

        let slack_wh = ["https://", "hooks.", "slack.com/", "services/", "T0000/B0000/XXXXXXXX"].concat();
        assert_eq!(scan_text(&slack_wh), vec!["Slack webhook URL"]);
    }
}
