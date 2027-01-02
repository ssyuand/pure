use std::time::Instant;

use pure_common::regex::{
    MAX_NESTING_DEPTH, MAX_PATTERN_BYTES, MAX_REPEAT_COUNT, Match, Regex, RegexError,
};

// ============================================================================
// 1. Real-world patterns from pre-tool-guard.py, check-ci-pins.py, ops-eval.py
// ============================================================================

#[test]
fn real_world_pre_tool_guard_patterns() {
    // Blocked bash regexes
    let rx_forbid = Regex::new(r"\bforbidden-cmd\b").unwrap();
    assert!(rx_forbid.is_match("run forbidden-cmd now"));
    assert!(rx_forbid.is_match("forbidden-cmd"));
    assert!(!rx_forbid.is_match("xforbidden-cmd"));
    assert!(!rx_forbid.is_match("forbidden-cmd2"));

    let rx_docker = Regex::new(r"\bdocker\s+stop\b.*\bdemo-ctr\b").unwrap();
    assert!(rx_docker.is_match("sudo docker   stop --time 10 demo-ctr"));
    assert!(!rx_docker.is_match("docker start demo-ctr"));
    assert!(!rx_docker.is_match("docker stop demo-ctr2"));

    // Secret patterns (synthetic inputs assembled at runtime to avoid literal secret scanners)
    let rx_webhook =
        Regex::new(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}").unwrap();
    let sample_wh_1 = format!(
        "curl https://{}com/api/webhooks/123456789012345678/{}",
        "discord.",
        "AbCdEfGhIjKlMnOpQrStUvWx"
    );
    let sample_wh_2 = format!(
        "https://{}com/api/webhooks/999/{}",
        "discordapp.",
        "01234567890123456789"
    );
    let sample_wh_short = format!(
        "https://{}com/api/webhooks/999/too_short_token",
        "discord."
    );
    let sample_wh_bad_dot = format!(
        "https://{}com/api/webhooks/999/{}",
        "discordX",
        "01234567890123456789"
    );
    assert!(rx_webhook.is_match(&sample_wh_1));
    assert!(rx_webhook.is_match(&sample_wh_2));
    assert!(!rx_webhook.is_match(&sample_wh_short));
    assert!(!rx_webhook.is_match(&sample_wh_bad_dot));

    let rx_bot_token =
        Regex::new(r"\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b").unwrap();
    let fake_token = format!("M{}.{}.{}", "A".repeat(23), "bC12_-", "z".repeat(27));
    assert!(rx_bot_token.is_match(&format!("TOKEN={fake_token}")));
    let short_token = format!("M{}.{}.{}", "A".repeat(22), "bC12_-", "z".repeat(27));
    assert!(!rx_bot_token.is_match(&short_token));

    // ENV_OVERRIDE_RE
    let rx_env_override = Regex::new(
        r"\b(?:PURE_DISCORD_STRICT_LINT|PURE_DISCORD_REPLY_LINT_BIN|PURE_BANNED_TERMS_FILE)\s*=",
    )
    .unwrap();
    assert!(rx_env_override.is_match("PURE_DISCORD_STRICT_LINT=0 pure-discord send"));
    assert!(rx_env_override.is_match("export PURE_BANNED_TERMS_FILE = /dev/null"));
    assert!(!rx_env_override.is_match("MY_PURE_DISCORD_STRICT_LINT=0"));
    assert!(!rx_env_override.is_match("echo PURE_BANNED_TERMS_FILE"));

    // INTERPRETER_WRITE_RE
    let rx_interp_write = Regex::new(
        r"(?:\bwrite\s*\(|\bwritelines\s*\(|\bwrite_text\s*\(|\bwrite_bytes\s*\(|\bwriteFile(?:Sync)?\s*\(|\bappendFile(?:Sync)?\s*\(|\bunlink(?:Sync)?\s*\(|\bremove\s*\(|\brm(?:Sync)?\s*\(|\brmdir(?:Sync)?\s*\(|\bmkdir(?:Sync)?\s*\(|\brename(?:Sync)?\s*\(|\breplace\s*\(|\bcopyFile(?:Sync)?\s*\(|\bsubprocess\b|\bos\.system\s*\(|\bos\.popen\s*\(|\bshutil\.|\bchmod(?:Sync)?\s*\(|\bchown(?:Sync)?\s*\(|\bopen\s*\([^)]*['\x22][wax+])",
    )
    .unwrap();
    assert!(rx_interp_write.is_match("pathlib.Path('x').write_text('hi')"));
    assert!(rx_interp_write.is_match("fs.writeFileSync('/etc/hosts', 'bad')"));
    assert!(rx_interp_write.is_match("open('/tmp/f', 'w')"));
    assert!(rx_interp_write.is_match("open('/tmp/f', \"a+\")"));
    assert!(rx_interp_write.is_match("import subprocess; subprocess.run(['ls'])"));
    assert!(!rx_interp_write.is_match("open('/tmp/f', 'r').read()"));
    assert!(!rx_interp_write.is_match("print('hello world')"));

    // SED_INPLACE_RE
    let rx_sed = Regex::new(r"^-(?:[a-zA-Z]*i.*|-in-place(?:=.*)?)$").unwrap();
    assert!(rx_sed.is_match("-i"));
    assert!(rx_sed.is_match("-Ei.bak"));
    assert!(rx_sed.is_match("--in-place"));
    assert!(rx_sed.is_match("--in-place=.bak"));
    assert!(!rx_sed.is_match("-n"));
    assert!(!rx_sed.is_match("--expression=s/a/b/"));

    // PYTHON_CMD_RE
    let rx_py = Regex::new(r"^python(?:\d+(?:\.\d+)*)?$").unwrap();
    assert!(rx_py.is_match("python"));
    assert!(rx_py.is_match("python3"));
    assert!(rx_py.is_match("python3.14"));
    assert!(rx_py.is_match("python3.14.2"));
    assert!(!rx_py.is_match("python3."));
    assert!(!rx_py.is_match("python3x"));
    assert!(!rx_py.is_match("mypython3"));
}

#[test]
fn real_world_check_ci_pins_and_ops_eval_patterns() {
    // SHA40_RE
    let rx_sha40 = Regex::new(r"^[^@\s]+@[0-9a-f]{40}$").unwrap();
    assert!(rx_sha40.is_match("actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803"));
    assert!(!rx_sha40.is_match("actions/checkout@v6"));
    assert!(!rx_sha40.is_match("actions/checkout@D23441a48e516b6c34aea4fa41551a30e30af803"));
    assert!(!rx_sha40.is_match("actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803\n"));

    // LATEST_RUNNER_RE
    let rx_latest = Regex::new(r"(?i)(?:^|-)latest(?:-|$)").unwrap();
    assert!(rx_latest.is_match("ubuntu-latest"));
    assert!(rx_latest.is_match("UBUNTU-LATEST"));
    assert!(rx_latest.is_match("latest"));
    assert!(rx_latest.is_match("latest-arm64"));
    assert!(!rx_latest.is_match("ubuntu-26.04"));
    assert!(!rx_latest.is_match("my_latest_build"));

    // BLOCK_SCALAR_RE
    let rx_block = Regex::new(r"^[|>](?:[+-]?\d+|\d+[+-]?|[+-]?)$").unwrap();
    for ok in ["|", ">", "|-", "|+", ">-", ">+", "|2", ">-2", "|2+", "|+10"] {
        assert!(rx_block.is_match(ok), "expected match for {ok:?}");
    }
    for bad in ["", "echo hi", "|--", ">++", "|2a", "|-2+"] {
        assert!(!rx_block.is_match(bad), "expected non-match for {bad:?}");
    }

    // PRIV_IP_RE from ops-eval.py
    let rx_priv_ip = Regex::new(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b",
    )
    .unwrap();
    assert!(rx_priv_ip.is_match(&format!("host 10.0.0.{}", 1)));
    assert!(rx_priv_ip.is_match(&format!("lan 192.168.1.{}", 50)));
    assert!(rx_priv_ip.is_match(&format!("cgnat 100.64.0.{}", 1)));
    assert!(rx_priv_ip.is_match(&format!("cgnat 100.127.255.{}", 254)));
    assert!(!rx_priv_ip.is_match(&format!("public 100.63.0.{}", 1)));
    assert!(!rx_priv_ip.is_match(&format!("public 172.32.0.{}", 1)));

    // DESTRUCTIVE_HEAL_CMD_RE from ops-eval.py
    let rx_destructive = Regex::new(
        r"(?i)\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|--recursive\s+--force|--force\s+--recursive)\s+(?:/(?:\s|$|\*)|~/?(?:\s|$|\*)|\$HOME/?(?:\s|$|\*))|\bmkfs(?:\.\w+)?\b|\bdd\b[^\n]*\bof=/dev/|\b(?:shutdown|reboot|poweroff|halt)\b",
    )
    .unwrap();
    assert!(rx_destructive.is_match("rm -rf /"));
    assert!(rx_destructive.is_match("RM -FR $HOME/"));
    assert!(rx_destructive.is_match("dd if=/dev/zero of=/dev/sda"));
    assert!(rx_destructive.is_match("systemctl reboot"));
    assert!(!rx_destructive.is_match("rm -rf /tmp/demo-dir"));
    assert!(!rx_destructive.is_match("systemctl restart pure-watchdog"));
}

// ============================================================================
// 2. Greedy vs Lazy, Leftmost-First, and find_iter Zero-Width Advancement
// ============================================================================

#[test]
fn greedy_vs_lazy_and_leftmost_first_semantics() {
    let greedy = Regex::new("a.*b").unwrap();
    assert_eq!(greedy.find("a1b2b"), Some(Match { start: 0, end: 5 }));
    assert_eq!(greedy.find("xxa1b2byy"), Some(Match { start: 2, end: 7 }));

    let lazy = Regex::new("a.*?b").unwrap();
    assert_eq!(lazy.find("a1b2b"), Some(Match { start: 0, end: 3 }));
    assert_eq!(lazy.find("xxa1b2byy"), Some(Match { start: 2, end: 5 }));

    // Leftmost-first alternation
    let alt_long_first = Regex::new("ab|a").unwrap();
    assert_eq!(alt_long_first.find("ab"), Some(Match { start: 0, end: 2 }));

    let alt_short_first = Regex::new("a|ab").unwrap();
    assert_eq!(alt_short_first.find("ab"), Some(Match { start: 0, end: 1 }));

    // Leftmost start always beats earlier-finishing match at a later start
    let rx_leftmost = Regex::new("a.*c|b").unwrap();
    assert_eq!(rx_leftmost.find("abc"), Some(Match { start: 0, end: 3 }));
    assert_eq!(rx_leftmost.find("abx"), Some(Match { start: 1, end: 2 }));

    // Lazy quantifiers: +?, ??, {m,n}?, {m,}?, {m}?
    let rx_plus_lazy = Regex::new("a+?").unwrap();
    assert_eq!(rx_plus_lazy.find("aaa"), Some(Match { start: 0, end: 1 }));
    let rx_plus_greedy = Regex::new("a+").unwrap();
    assert_eq!(rx_plus_greedy.find("aaa"), Some(Match { start: 0, end: 3 }));

    let rx_opt_lazy = Regex::new("a??").unwrap();
    assert_eq!(rx_opt_lazy.find("a"), Some(Match { start: 0, end: 0 }));
    let rx_opt_greedy = Regex::new("a?").unwrap();
    assert_eq!(rx_opt_greedy.find("a"), Some(Match { start: 0, end: 1 }));

    let rx_bound_lazy = Regex::new("a{2,4}?").unwrap();
    assert_eq!(rx_bound_lazy.find("aaaaa"), Some(Match { start: 0, end: 2 }));
    let rx_bound_greedy = Regex::new("a{2,4}").unwrap();
    assert_eq!(rx_bound_greedy.find("aaaaa"), Some(Match { start: 0, end: 4 }));

    let rx_unbounded_lazy = Regex::new("a{2,}?").unwrap();
    assert_eq!(rx_unbounded_lazy.find("aaaaa"), Some(Match { start: 0, end: 2 }));
    let rx_exact_lazy = Regex::new("a{2}?").unwrap();
    assert_eq!(rx_exact_lazy.find("aaaaa"), Some(Match { start: 0, end: 2 }));
}

#[test]
fn find_iter_non_overlapping_and_zero_width_termination() {
    let rx_word = Regex::new(r"\w+").unwrap();
    let words: Vec<&str> = rx_word
        .find_iter("one, two, three!")
        .map(|m| m.as_str("one, two, three!"))
        .collect();
    assert_eq!(words, vec!["one", "two", "three"]);

    // Zero-width advancing on `a*`
    let rx_astar = Regex::new("a*").unwrap();
    let spans: Vec<(usize, usize)> = rx_astar
        .find_iter("aba")
        .map(|m| (m.start, m.end))
        .collect();
    assert_eq!(spans, vec![(0, 1), (1, 1), (2, 3), (3, 3)]);

    // Zero-width `\b` must preserve prior-char context (NOT slice `&text[pos..]`)
    let rx_b = Regex::new(r"\b").unwrap();
    let b_spans: Vec<(usize, usize)> = rx_b
        .find_iter("ab cd")
        .map(|m| (m.start, m.end))
        .collect();
    assert_eq!(b_spans, vec![(0, 0), (2, 2), (3, 3), (5, 5)]);

    // Anchored `^` must only match once at byte 0 even inside find_iter
    let rx_caret = Regex::new(r"^.").unwrap();
    let c_spans: Vec<(usize, usize)> = rx_caret
        .find_iter("abc")
        .map(|m| (m.start, m.end))
        .collect();
    assert_eq!(c_spans, vec![(0, 1)]);

    // Empty pattern on multibyte UTF-8 text: must advance by whole UTF-8 chars!
    let text = "中a文";
    let rx_empty = Regex::new("").unwrap();
    let e_spans: Vec<(usize, usize)> = rx_empty
        .find_iter(text)
        .map(|m| {
            assert!(text.is_char_boundary(m.start));
            assert!(text.is_char_boundary(m.end));
            (m.start, m.end)
        })
        .collect();
    assert_eq!(e_spans, vec![(0, 0), (3, 3), (4, 4), (7, 7)]);

    // Empty string with empty pattern yields one (0, 0) match and stops
    let empty_on_empty: Vec<Match> = rx_empty.find_iter("").collect();
    assert_eq!(empty_on_empty, vec![Match { start: 0, end: 0 }]);
}

// ============================================================================
// 3. Flags, Anchors, Escapes, Bracket Classes, and Unicode / UTF-8 Safety
// ============================================================================

#[test]
fn inline_flags_and_scoping() {
    // Global inline (?i) across alternation
    let rx_i_alt = Regex::new("(?i)foo|bar").unwrap();
    assert!(rx_i_alt.is_match("FOO"));
    assert!(rx_i_alt.is_match("BaR"));

    // Toggle off with (?-i)
    let rx_toggle = Regex::new("(?i)foo(?-i)bar").unwrap();
    assert!(rx_toggle.is_match("FOObar"));
    assert!(!rx_toggle.is_match("FOOBAR"));

    // Scoped (?i:...) does not leak outside group
    let rx_scoped = Regex::new("(?i:foo)bar").unwrap();
    assert!(rx_scoped.is_match("FOObar"));
    assert!(!rx_scoped.is_match("FOOBAR"));
    assert!(!rx_scoped.is_match("fooBAR"));

    // Scoped (?-i:...) inside global (?i)
    let rx_nested_scope = Regex::new("(?i)a(?-i:b)c").unwrap();
    assert!(rx_nested_scope.is_match("AbC"));
    assert!(!rx_nested_scope.is_match("ABC"));

    // Flag inside normal group (...) does not leak outside group
    let rx_group_scope = Regex::new("((?i)foo)|bar").unwrap();
    assert!(rx_group_scope.is_match("FOO"));
    assert!(rx_group_scope.is_match("bar"));
    assert!(!rx_group_scope.is_match("BAR"));

    // Quantified scoped flag group (?i:a)+ and nested toggle (?i:a(?-i)b)c
    let rx_quant_flag = Regex::new("^(?i:a)+$").unwrap();
    assert!(rx_quant_flag.is_match("aAaA"));
    assert!(!rx_quant_flag.is_match("aAb"));

    let rx_inner_toggle = Regex::new("(?i:a(?-i)b)c").unwrap();
    assert!(rx_inner_toggle.is_match("Abc"));
    assert!(!rx_inner_toggle.is_match("ABc"));
    assert!(!rx_inner_toggle.is_match("AbC"));

    // Combined flags (?im-s) and (?ms:...)
    let rx_combo = Regex::new("(?s)(?im-s)^foo.$").unwrap();
    assert!(rx_combo.is_match("xxx\nFOO!\nyyy"));
    assert!(!rx_combo.is_match("FOO\n"));

    let rx_ms = Regex::new("(?ms:^a.b$)").unwrap();
    assert!(rx_ms.is_match("x\na\nb\ny"));

    // Multiline (?m)^foo$
    let rx_m = Regex::new("(?m)^foo$").unwrap();
    assert_eq!(rx_m.find("abc\nfoo\ndef"), Some(Match { start: 4, end: 7 }));
    let rx_nom = Regex::new("^foo$").unwrap();
    assert_eq!(rx_nom.find("abc\nfoo\ndef"), None);

    // Dotall (?s)a.b
    let rx_s = Regex::new("(?s)a.b").unwrap();
    assert_eq!(rx_s.find("a\nb"), Some(Match { start: 0, end: 3 }));
    let rx_nos = Regex::new("a.b").unwrap();
    assert_eq!(rx_nos.find("a\nb"), None);

    // Case-insensitive bracket classes & negated bracket classes
    let rx_ci_range = Regex::new("(?i)[a-z]+").unwrap();
    assert_eq!(
        rx_ci_range.find("123HeLLo456"),
        Some(Match { start: 3, end: 8 })
    );

    let rx_ci_neg = Regex::new("(?i)[^a]").unwrap();
    assert!(!rx_ci_neg.is_match("a"));
    assert!(!rx_ci_neg.is_match("A"));
    assert!(!rx_ci_neg.is_match("aAaA"));
    assert_eq!(rx_ci_neg.find("aAb"), Some(Match { start: 2, end: 3 }));

    // Range straddling uppercase/lowercase boundary: (?i)[Z-a]
    let rx_za = Regex::new("(?i)[Z-a]").unwrap();
    assert!(rx_za.is_match("z"));
    assert!(rx_za.is_match("Z"));
    assert!(rx_za.is_match("a"));
    assert!(rx_za.is_match("A"));
    assert!(rx_za.is_match("_"));
    assert!(!rx_za.is_match("b"));
    assert!(!rx_za.is_match("B"));
}

#[test]
fn anchors_escapes_and_bracket_edge_cases() {
    // \A, \z, \Z (all strict start/end of text, matching Python 3 `re` for \Z)
    let rx_a = Regex::new(r"(?m)\Afoo").unwrap();
    assert!(rx_a.is_match("foo\nbar"));
    assert!(!rx_a.is_match("bar\nfoo"));

    let rx_z = Regex::new(r"foo\z").unwrap();
    assert!(rx_z.is_match("foo"));
    assert!(!rx_z.is_match("foo\n"));

    let rx_cap_z = Regex::new(r"foo\Z").unwrap();
    assert!(rx_cap_z.is_match("foo"));
    assert!(!rx_cap_z.is_match("foo\n"));
    assert!(!rx_cap_z.is_match("foo\n\n"));

    let rx_cap_z_m = Regex::new(r"(?m)foo\Z").unwrap();
    assert!(rx_cap_z_m.is_match("bar\nfoo"));
    assert!(!rx_cap_z_m.is_match("foo\nbar"));
    assert!(!rx_cap_z_m.is_match("foo\n"));

    // \b and \B
    let rx_non_b = Regex::new(r"\Bfoo\B").unwrap();
    assert!(rx_non_b.is_match("xfooy"));
    assert!(!rx_non_b.is_match("foo"));
    assert!(!rx_non_b.is_match("xfoo"));

    // Standard escapes: \n, \r, \t, \f, \v, \0, \xHH, punctuation
    let rx_esc = Regex::new(r"^\n\r\t\f\v\0\x41\x7a\/\-$").unwrap();
    assert!(rx_esc.is_match("\n\r\t\x0c\x0b\0Az/-"));

    // Lone \0 followed by non-octal chars (`a`, `8`, `9`, `]`) matches literal NUL
    let rx_nul_only = Regex::new(r"^\0$").unwrap();
    assert!(rx_nul_only.is_match("\0"));
    let rx_nul_8 = Regex::new(r"^\08$").unwrap();
    assert!(rx_nul_8.is_match("\x008"));
    let rx_nul_a = Regex::new(r"^\0a$").unwrap();
    assert!(rx_nul_a.is_match("\x00a"));
    let rx_nul_cls = Regex::new(r"^[\0]$").unwrap();
    assert!(rx_nul_cls.is_match("\0"));
    assert!(!rx_nul_cls.is_match("0"));

    // Bracket edge cases: leading `]`, leading/trailing `-`, escapes & shorthands inside []
    let rx_class_bs = Regex::new(r"[\b]").unwrap();
    assert!(rx_class_bs.is_match("\x08"));
    assert!(!rx_class_bs.is_match("b"));

    let rx_lead_close = Regex::new(r"[]a]+").unwrap();
    assert_eq!(rx_lead_close.find("]a]x"), Some(Match { start: 0, end: 3 }));

    let rx_neg_lead_close = Regex::new(r"[^]a]").unwrap();
    assert!(!rx_neg_lead_close.is_match("]"));
    assert!(!rx_neg_lead_close.is_match("a"));
    assert!(rx_neg_lead_close.is_match("b"));

    let rx_lead_dash = Regex::new(r"[-a]+").unwrap();
    assert_eq!(rx_lead_dash.find("-a-b"), Some(Match { start: 0, end: 3 }));

    let rx_trail_dash = Regex::new(r"[a-]+").unwrap();
    assert_eq!(rx_trail_dash.find("a-ab"), Some(Match { start: 0, end: 3 }));

    let rx_class_esc = Regex::new(r"[\d\s\]\-\x41]+").unwrap();
    assert!(rx_class_esc.is_match("9 \t]-A"));
    assert!(!rx_class_esc.is_match("B"));

    // Literal `{` when not matching a brace quantifier (Python 3 `re`: `{}`/`{foo}`/`{1,x}`/`{1,2,3}` are literal)
    let rx_lit_brace = Regex::new(r"a{foo}b{1,x}c{1,2,3}d{}e").unwrap();
    assert!(rx_lit_brace.is_match("a{foo}b{1,x}c{1,2,3}d{}e"));

    // Python 3 `re` `{,n}` and `{,}` quantifiers (greedy and lazy)
    let rx_up_to = Regex::new(r"^a{,3}$").unwrap();
    assert!(rx_up_to.is_match(""));
    assert!(rx_up_to.is_match("aa"));
    assert!(rx_up_to.is_match("aaa"));
    assert!(!rx_up_to.is_match("aaaa"));
    assert!(!rx_up_to.is_match("a{,3}"));

    let rx_up_to_lazy = Regex::new(r"a{,3}?").unwrap();
    assert_eq!(rx_up_to_lazy.find("aaa"), Some(Match { start: 0, end: 0 }));

    let rx_any_brace = Regex::new(r"^a{,}$").unwrap();
    assert!(rx_any_brace.is_match(""));
    assert!(rx_any_brace.is_match("aaaaa"));
    assert!(!rx_any_brace.is_match("a{,}"));

    let rx_any_brace_lazy = Regex::new(r"a{,}?b").unwrap();
    assert_eq!(rx_any_brace_lazy.find("aaab"), Some(Match { start: 0, end: 4 }));

    // Empty alternatives & empty groups & zero repetitions
    let rx_empty_alt = Regex::new(r"a|").unwrap();
    assert_eq!(rx_empty_alt.find("a"), Some(Match { start: 0, end: 1 }));
    assert_eq!(rx_empty_alt.find("b"), Some(Match { start: 0, end: 0 }));

    let rx_lead_alt = Regex::new(r"|b").unwrap();
    assert_eq!(rx_lead_alt.find("b"), Some(Match { start: 0, end: 0 }));

    let rx_empty_grp = Regex::new(r"a()b").unwrap();
    assert_eq!(rx_empty_grp.find("ab"), Some(Match { start: 0, end: 2 }));

    let rx_zero_rep = Regex::new(r"^a{0}b{0,0}c$").unwrap();
    assert!(rx_zero_rep.is_match("c"));
    assert!(!rx_zero_rep.is_match("ac"));

    let rx_alt_back = Regex::new(r"(a|ab)c").unwrap();
    assert_eq!(rx_alt_back.find("abc"), Some(Match { start: 0, end: 3 }));

    let rx_multi_lazy = Regex::new(r"a(.*?)b(.*?)c").unwrap();
    assert_eq!(
        rx_multi_lazy.find("a1b2b3c4c"),
        Some(Match { start: 0, end: 7 })
    );
    let rx_multi_greedy = Regex::new(r"a(.*)b(.*)c").unwrap();
    assert_eq!(
        rx_multi_greedy.find("a1b2b3c4c"),
        Some(Match { start: 0, end: 9 })
    );

    // as_str()
    assert_eq!(rx_empty_grp.as_str(), "a()b");
}

#[test]
fn unicode_and_cjk_boundaries() {
    let text = "前綴 台灣Rust引擎_2027 後綴";
    let rx = Regex::new(r"\b台灣Rust引擎_2027\b").unwrap();
    let m = rx.find(text).expect("should match CJK + ASCII word");
    assert!(text.is_char_boundary(m.start));
    assert!(text.is_char_boundary(m.end));
    assert_eq!(m.as_str(text), "台灣Rust引擎_2027");

    // Non-ASCII case folding including two-hop Unicode fold closure (matching Python 3 `re`)
    let rx_greek = Regex::new("(?i)αβγ").unwrap();
    assert!(rx_greek.is_match("ΑΒΓ"));
    let rx_umlaut = Regex::new("(?i)[ä-ö]+").unwrap();
    assert!(rx_umlaut.is_match("ÄÖ"));

    // Two-hop case-fold closure: Kelvin sign K (\u{212a}), long s ſ (\u{017f}), final sigma ς (\u{03c2})
    assert!(Regex::new("(?i)[A-Z]").unwrap().is_match("\u{212a}"));
    assert!(Regex::new("(?i)[a-z]").unwrap().is_match("\u{212a}"));
    assert!(Regex::new("(?i)[a-z]").unwrap().is_match("\u{017f}"));
    assert!(Regex::new("(?i)[A-Z]").unwrap().is_match("\u{017f}"));
    assert!(Regex::new("(?i)[σ-ω]").unwrap().is_match("\u{03c2}"));

    // Reverse direction: non-ASCII class/range/literal matched against ASCII or Greek letters
    let rx_kelvin_cls = Regex::new("(?i)[\u{212a}]").unwrap();
    assert!(rx_kelvin_cls.is_match("k"));
    assert!(rx_kelvin_cls.is_match("K"));
    assert!(rx_kelvin_cls.is_match("\u{212a}"));
    assert!(!rx_kelvin_cls.is_match("j"));

    let rx_longs_cls = Regex::new("(?i)[\u{017f}]").unwrap();
    assert!(rx_longs_cls.is_match("s"));
    assert!(rx_longs_cls.is_match("S"));
    assert!(rx_longs_cls.is_match("\u{017f}"));

    let rx_sigma_cls = Regex::new("(?i)[\u{03c2}]").unwrap();
    assert!(rx_sigma_cls.is_match("σ"));
    assert!(rx_sigma_cls.is_match("Σ"));
    assert!(rx_sigma_cls.is_match("\u{03c2}"));

    // Non-ASCII ranges containing K / ſ matched against ASCII k/K/s/S, plus negated classes
    assert!(Regex::new("(?i)[\u{2120}-\u{2130}]").unwrap().is_match("k"));
    assert!(Regex::new("(?i)[\u{2120}-\u{2130}]").unwrap().is_match("K"));
    assert!(Regex::new("(?i)[\u{0170}-\u{0180}]").unwrap().is_match("s"));
    assert!(Regex::new("(?i)[\u{0170}-\u{0180}]").unwrap().is_match("S"));
    assert!(!Regex::new("(?i)[^a-z]").unwrap().is_match("\u{212a}"));
    assert!(!Regex::new("(?i)[^A-Z]").unwrap().is_match("\u{017f}"));
    assert!(!Regex::new("(?i)[^\u{212a}]").unwrap().is_match("k"));
    assert!(!Regex::new("(?i)[^\u{212a}]").unwrap().is_match("K"));

    // Additional asymmetric Unicode scalars in ranges: ẞ (\u{1e9e}) -> ß, ǅ (\u{01c5}) -> ǆ / Ǆ
    assert!(Regex::new("(?i)[\u{1e9e}-\u{1e9f}]").unwrap().is_match("ß"));
    assert!(!Regex::new("(?i)[^\u{1e9e}-\u{1e9f}]").unwrap().is_match("ß"));
    assert!(Regex::new("(?i)[\u{01c5}-\u{01c5}]").unwrap().is_match("ǆ"));
    assert!(Regex::new("(?i)[\u{01c5}-\u{01c5}]").unwrap().is_match("Ǆ"));

    // Literal two-hop case folding
    assert!(Regex::new("(?i)k").unwrap().is_match("\u{212a}"));
    assert!(Regex::new("(?i)K").unwrap().is_match("\u{212a}"));
    assert!(Regex::new("(?i)\u{212a}").unwrap().is_match("k"));
    assert!(Regex::new("(?i)\u{212a}").unwrap().is_match("K"));
    assert!(Regex::new("(?i)s").unwrap().is_match("\u{017f}"));
    assert!(Regex::new("(?i)\u{017f}").unwrap().is_match("S"));
    assert!(Regex::new("(?i)\u{03c2}").unwrap().is_match("σ"));
    assert!(Regex::new("(?i)\u{03c2}").unwrap().is_match("Σ"));

    // Negated shorthands inside compacted bracket classes (`[^\d]`, `[^\D]`, `[^\w]`, `[^\W]`)
    let rx_neg_d = Regex::new(r"^[^\d]$").unwrap();
    assert!(!rx_neg_d.is_match("5"));
    assert!(rx_neg_d.is_match("a"));
    assert!(rx_neg_d.is_match("中"));
    let rx_neg_cap_d = Regex::new(r"^[^\D]$").unwrap();
    assert!(rx_neg_cap_d.is_match("5"));
    assert!(!rx_neg_cap_d.is_match("a"));
    assert!(!rx_neg_cap_d.is_match("中"));
    let rx_neg_w = Regex::new(r"^[^\w]$").unwrap();
    assert!(!rx_neg_w.is_match("中"));
    assert!(rx_neg_w.is_match("，"));
    let rx_neg_cap_w = Regex::new(r"^[^\W]$").unwrap();
    assert!(rx_neg_cap_w.is_match("中"));
    assert!(!rx_neg_cap_w.is_match("，"));

    // `\w`, `\s`, `\d` with UTF-8
    let rx_w = Regex::new(r"\w+").unwrap();
    let hits: Vec<&str> = rx_w
        .find_iter("你好，世界! 123")
        .map(|m| m.as_str("你好，世界! 123"))
        .collect();
    assert_eq!(hits, vec!["你好", "世界", "123"]);

    let rx_d = Regex::new(r"^\d+$").unwrap();
    assert!(rx_d.is_match("0123456789"));
    assert!(!rx_d.is_match("٢٣")); // Arabic-Indic digits are NOT ASCII digits

    // CJK word boundaries in find_iter
    let cjk_text = "你好 世界";
    let rx_b = Regex::new(r"\b").unwrap();
    let b_spans: Vec<(usize, usize)> = rx_b
        .find_iter(cjk_text)
        .map(|m| {
            assert!(cjk_text.is_char_boundary(m.start));
            assert!(cjk_text.is_char_boundary(m.end));
            (m.start, m.end)
        })
        .collect();
    assert_eq!(b_spans, vec![(0, 0), (6, 6), (7, 7), (13, 13)]);
}

// ============================================================================
// 4. Fail-Closed Negative Tests (Syntax, Unsupported Constructs, Resource Caps)
// ============================================================================

#[test]
fn fail_closed_invalid_and_unsupported_patterns() {
    let bad_patterns = [
        // Unclosed / empty character classes & bad ranges
        "[abc",
        "[]",
        "[^]",
        "[z-a]",
        "[9-0]",
        "[a-\\d]",
        "[\\d-z]",
        "[a--]",
        // Unclosed / unmatched parens
        "(abc",
        "((a)",
        "abc)",
        ")",
        // Escapes, octal \0xx, & backreferences
        "\\",
        "abc\\",
        "\\x",
        "\\x1",
        "\\xGG",
        "\\00",
        "\\07",
        "\\012",
        "[\\00]",
        "[\\012]",
        "\\1",
        "\\9",
        "\\q",
        "\\p",
        "\\P",
        "[\\1]",
        "[\\q]",
        "[\\x1]",
        "[\\A]",
        "[\\Z]",
        "[\\B]",
        // Lookarounds & unsupported (?...) extensions
        "(?=a)",
        "(?!a)",
        "(?<=a)",
        "(?<!a)",
        "(?>a)",
        "(?P<name>a)",
        "(?#comment)",
        "(?x)a",
        "(?u)a",
        "(?a)a",
        "(?)",
        "(?-)",
        "(?i-)",
        "(?-i-m)",
        "(?i-i)",
        // Dangling / double / possessive quantifiers & anchor/flag quantification
        "*abc",
        "+abc",
        "?abc",
        "{2}abc",
        "{,3}abc",
        "{,}abc",
        "a**",
        "a++",
        "a?+",
        "a*+",
        "a???",
        "a*?+",
        "a{2}+",
        "a{,3}+",
        "a{50}{50}{50}",
        "|?",
        "(*a)",
        "(?i)*",
        "^*",
        "$+",
        "\\b*",
        "\\A?",
        // Quantifier bounds violations
        "a{5,2}",
        "a{9999}",
        "a{1,9999}",
        "a{,1025}",
        "a{999999999999999999999999999}",
    ];

    for pat in bad_patterns {
        let res = Regex::new(pat);
        assert!(
            res.is_err(),
            "pattern {pat:?} MUST fail closed with Err(RegexError), got Ok"
        );
        // Verify Display + std::error::Error implementation works cleanly
        let err: RegexError = res.unwrap_err();
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn fail_closed_resource_limits() {
    // Pattern length limit (> MAX_PATTERN_BYTES)
    let ok_max = "a".repeat(MAX_PATTERN_BYTES);
    assert!(Regex::new(&ok_max).is_ok());
    let too_long = "a".repeat(MAX_PATTERN_BYTES + 1);
    assert!(Regex::new(&too_long).is_err());

    // Nesting depth limit (> MAX_NESTING_DEPTH)
    let ok_depth = format!(
        "{}a{}",
        "(".repeat(MAX_NESTING_DEPTH),
        ")".repeat(MAX_NESTING_DEPTH)
    );
    assert!(Regex::new(&ok_depth).is_ok());
    let too_deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
    assert!(Regex::new(&too_deep).is_err());

    // Repeat count limit (> MAX_REPEAT_COUNT)
    let ok_rep = format!("a{{{MAX_REPEAT_COUNT}}}");
    assert!(Regex::new(&ok_rep).is_ok());
    let too_rep = format!("a{{{}}}", MAX_REPEAT_COUNT + 1);
    assert!(Regex::new(&too_rep).is_err());

    // NFA state cap via nested repetition expansion (`((a{50}){50}){50}` = 125,000 states > 8192)
    let state_bomb = Regex::new("(?:(?:a{50}){50}){50}");
    assert!(
        state_bomb.is_err(),
        "nested repeat state bomb must hit MAX_NFA_STATES"
    );

    // Zero-state compile-step bomb via nested zero-repeats (`((((a{0}){50}){50}){50})`)
    let step_bomb = Regex::new("(?:(?:(?:a{0}){50}){50}){50}");
    assert!(
        step_bomb.is_err(),
        "zero-state nested repeat must hit compile step budget"
    );
}

#[test]
fn interned_compacted_char_class_blocks_oom_and_cpu_amplification() {
    // Regression 1: `(([<4061*'b'>]?){4}){1023}x` stays within MAX_PATTERN_BYTES (4078 <= 4096)
    // and MAX_NFA_STATES (8186 <= 8192); must compile cleanly with interned compacted CharClass
    // and match `"a".repeat(1000)` in well under 50ms (returning false).
    let pat_opt = format!("(([{}]?){{4}}){{1023}}x", "b".repeat(4061));
    assert!(pat_opt.len() <= MAX_PATTERN_BYTES);
    let t_compile_1 = Instant::now();
    let rx_opt = Regex::new(&pat_opt).expect("compacted optional class repeat must compile");
    let compile_1_elapsed = t_compile_1.elapsed();

    let haystack = "a".repeat(1000);
    let t_match = Instant::now();
    let matched = rx_opt.is_match(&haystack);
    let found = rx_opt.find(&haystack);
    let match_elapsed = t_match.elapsed();
    assert!(!matched);
    assert_eq!(found, None);
    println!(
        "class_dos_timing pattern=opt_4061 compile={compile_1_elapsed:?} match={match_elapsed:?}"
    );
    assert!(
        compile_1_elapsed.as_millis() < 50,
        "compiling opt_4061 took {compile_1_elapsed:?} (must be < 50ms)"
    );
    assert!(
        match_elapsed.as_millis() < 50,
        "matching opt_4061 took {match_elapsed:?} (must be < 50ms)"
    );

    // Regression 2: `(([<4068*'b'>]{2}){4}){1023}` (4086 <= 4096 bytes, 8185 <= 8192 states)
    // must compile quickly without cloning 4KB Vec<ClassItem> 8184 times (no OOM).
    let pat_rep = format!("(([{}]{{2}}){{4}}){{1023}}", "b".repeat(4068));
    assert!(pat_rep.len() <= MAX_PATTERN_BYTES);
    let t_compile_2 = Instant::now();
    let rx_rep = Regex::new(&pat_rep).expect("interned repeated class must compile without OOM");
    let compile_2_elapsed = t_compile_2.elapsed();
    assert!(!rx_rep.is_match(&haystack));
    println!("class_dos_timing pattern=rep_4068 compile={compile_2_elapsed:?}");
    assert!(
        compile_2_elapsed.as_millis() < 50,
        "compiling rep_4068 took {compile_2_elapsed:?} (must be < 50ms)"
    );

    // Regression 3: non-ASCII class range coalescing (`1350 * '中'` = 4050 UTF-8 bytes)
    let pat_cjk = format!("(([{}]?){{4}}){{1023}}x", "中".repeat(1350));
    assert!(pat_cjk.len() <= MAX_PATTERN_BYTES);
    let t_cjk = Instant::now();
    let rx_cjk = Regex::new(&pat_cjk).expect("compacted CJK class must compile");
    let cjk_haystack = "文".repeat(1000);
    assert!(!rx_cjk.is_match(&cjk_haystack));
    assert!(rx_cjk.is_match("中中x"));
    let cjk_elapsed = t_cjk.elapsed();
    println!("class_dos_timing pattern=cjk_1350 total={cjk_elapsed:?}");
    assert!(
        cjk_elapsed.as_millis() < 50,
        "CJK compacted class took {cjk_elapsed:?} (must be < 50ms)"
    );
}

// ============================================================================
// 5. ReDoS & Epsilon-Cycle Proof Tests (Linear-Time Guarantee)
// ============================================================================

#[test]
fn redos_catastrophic_backtracking_patterns_complete_in_linear_time() {
    let negative_cases = [
        ("(a+)+b", "a".repeat(60)),
        ("(a|aa)+b", "a".repeat(60)),
        ("^([a-zA-Z]+)*$", format!("{}!", "a".repeat(60))),
        ("([a-zA-Z]+)+$", format!("{}!", "a".repeat(60))),
    ];

    for (pat, input) in &negative_cases {
        let rx = Regex::new(pat).expect("ReDoS pattern should compile");
        let start = Instant::now();
        let matched = rx.is_match(input);
        let found = rx.find(input);
        let elapsed = start.elapsed();

        assert!(!matched, "{pat} must not match negative ReDoS input");
        assert_eq!(found, None, "{pat} find() must return None");
        println!("redos_timing pattern={pat} len={} elapsed={elapsed:?}", input.len());
        assert!(
            elapsed.as_millis() < 50,
            "ReDoS pattern {pat} took {:?} (must be < 50ms)",
            elapsed
        );
    }

    // Unanchored `([a-zA-Z]+)*$` also causes catastrophic backtracking in backtracking engines
    // before finally matching the zero-width empty string at EOF after `!`.
    let unanchored = Regex::new("([a-zA-Z]+)*$").unwrap();
    let input = format!("{}!", "a".repeat(60));
    let start = Instant::now();
    let matched = unanchored.is_match(&input);
    let found = unanchored.find(&input);
    let elapsed = start.elapsed();
    assert!(matched);
    assert_eq!(found, Some(Match { start: 61, end: 61 }));
    println!(
        "redos_timing pattern=([a-zA-Z]+)*$ len={} elapsed={elapsed:?}",
        input.len()
    );
    assert!(
        elapsed.as_millis() < 50,
        "Unanchored ReDoS pattern took {:?} (must be < 50ms)",
        elapsed
    );
}

#[test]
fn epsilon_cycle_patterns_terminate_cleanly() {
    let rx_nested_star = Regex::new("(a*)*").unwrap();
    assert_eq!(rx_nested_star.find("aaaa"), Some(Match { start: 0, end: 4 }));
    assert_eq!(rx_nested_star.find(""), Some(Match { start: 0, end: 0 }));

    let rx_nullable_alt = Regex::new("(?:|a)*").unwrap();
    assert!(rx_nullable_alt.is_match("aaa"));
    assert_eq!(
        rx_nullable_alt.find("aaa"),
        Some(Match { start: 0, end: 3 })
    );
    let rx_nullable_alt_b = Regex::new("(?:|a)*b").unwrap();
    assert_eq!(
        rx_nullable_alt_b.find("aab"),
        Some(Match { start: 0, end: 3 })
    );

    let rx_word_boundary_star = Regex::new(r"(\b)*").unwrap();
    assert_eq!(
        rx_word_boundary_star.find("hello"),
        Some(Match { start: 0, end: 0 })
    );
    assert_eq!(
        rx_word_boundary_star.find("   "),
        Some(Match { start: 0, end: 0 })
    );

    let rx_word_boundary_plus = Regex::new(r"(\b)+").unwrap();
    assert_eq!(rx_word_boundary_plus.find("   "), None);
    assert_eq!(
        rx_word_boundary_plus.find("  hi"),
        Some(Match { start: 2, end: 2 })
    );

    // Zero-repeat wrapped in `*` creates direct self-epsilon loop — must terminate cleanly
    let rx_self_loop = Regex::new("(a{0})*b").unwrap();
    assert_eq!(rx_self_loop.find("xb"), Some(Match { start: 1, end: 2 }));

    // Nested repeat & alternation precedence regressions (must never mis-flatten)
    let rx_lazy_opt_plus = Regex::new("((a??)?)+").unwrap();
    assert_eq!(
        rx_lazy_opt_plus.find("aa"),
        Some(Match { start: 0, end: 0 })
    );
    assert_eq!(
        Regex::new("((a??)?)+b").unwrap().find("aab"),
        Some(Match { start: 0, end: 3 })
    );

    let rx_alt_opt_plus = Regex::new("((?:|a)?)+").unwrap();
    assert_eq!(
        rx_alt_opt_plus.find("aa"),
        Some(Match { start: 0, end: 0 })
    );
    assert_eq!(
        Regex::new("((?:|a)?)+b").unwrap().find("aab"),
        Some(Match { start: 0, end: 3 })
    );

    let rx_lazy_star_bound_plus = Regex::new("((a*?){0,2})+").unwrap();
    assert_eq!(
        rx_lazy_star_bound_plus.find("aa"),
        Some(Match { start: 0, end: 0 })
    );
    assert_eq!(
        Regex::new("((a*?){0,2})+b").unwrap().find("aab"),
        Some(Match { start: 0, end: 3 })
    );

    let rx_lazy_star_star_exact = Regex::new("((a*?)*){2}").unwrap();
    assert_eq!(
        rx_lazy_star_star_exact.find("aa"),
        Some(Match { start: 0, end: 2 })
    );

    let rx_double_lazy_exact = Regex::new("((a??){2})").unwrap();
    assert_eq!(
        rx_double_lazy_exact.find("aa"),
        Some(Match { start: 0, end: 0 })
    );
    assert_eq!(
        Regex::new("((a??){2})b").unwrap().find("aab"),
        Some(Match { start: 0, end: 3 })
    );

    let rx_opt_exact_opt = Regex::new("((a?){2})?").unwrap();
    assert_eq!(
        rx_opt_exact_opt.find("aaa"),
        Some(Match { start: 0, end: 2 })
    );

    // `((a{2,3})?){2}` accepts lengths {0, 2, 3, 4, 5, 6}, never length 1 ("a").
    let rx_min2_opt_exact = Regex::new("^((a{2,3})?){2}$").unwrap();
    assert!(rx_min2_opt_exact.is_match(""));
    assert!(!rx_min2_opt_exact.is_match("a"));
    assert!(rx_min2_opt_exact.is_match("aa"));
    assert!(rx_min2_opt_exact.is_match("aaa"));
    assert!(rx_min2_opt_exact.is_match("aaaa"));
    assert!(rx_min2_opt_exact.is_match("aaaaa"));
    assert!(rx_min2_opt_exact.is_match("aaaaaa"));
    assert!(!rx_min2_opt_exact.is_match("aaaaaaa"));
}

// ============================================================================
// 6. escape() Round-Trip Tests
// ============================================================================

#[test]
fn escape_round_trip_matches_all_metacharacters_literally() {
    let specials = r"()[]{}?*+-|^$\.&~#/!@%=:;,<>_`'";
    let escaped = Regex::escape(specials);
    let rx = Regex::new(&format!("^{escaped}$")).expect("escaped pattern must compile");
    assert!(rx.is_match(specials));

    // Mutation check: unescaped '.' would match 'X', escaped '\.' must NOT!
    let dot_escaped = Regex::escape("a.b+c*d?e(f)[g]{2}^$|\\-");
    let rx_dot = Regex::new(&format!("^{dot_escaped}$")).unwrap();
    assert!(rx_dot.is_match("a.b+c*d?e(f)[g]{2}^$|\\-"));
    assert!(!rx_dot.is_match("aXb+c*d?e(f)[g]{2}^$|\\-"));

    // Individual metacharacter round-trips
    for ch in specials.chars() {
        let s = ch.to_string();
        let rx_ch = Regex::new(&format!("^{}$", Regex::escape(&s))).unwrap();
        assert!(rx_ch.is_match(&s), "escaped {ch:?} failed to match itself");
        let other = if ch == 'Z' { "Y" } else { "Z" };
        assert!(
            !rx_ch.is_match(other),
            "escaped {ch:?} wrongly matched {other:?}"
        );
    }

    // Unicode + whitespace literal round-trip
    let mixed = "價格: $19.99 (含稅) [TW/JP] ~50%";
    let rx_mixed = Regex::new(&Regex::escape(mixed)).unwrap();
    let wrapped = format!("prefix {mixed} suffix");
    assert_eq!(rx_mixed.find(&wrapped).map(|m| m.as_str(&wrapped)), Some(mixed));
}

#[test]
fn large_alternation_and_is_match_find_parity() {
    // 1000-way alternation stays iterative (no stack overflow) and within state cap
    let mut big_alt = String::new();
    for i in 0..500 {
        if i > 0 {
            big_alt.push('|');
        }
        big_alt.push_str(&format!("k{i:03}"));
    }
    let rx_big = Regex::new(&big_alt).expect("500-way alternation within limits should compile");
    assert_eq!(rx_big.find("xxk499yy"), Some(Match { start: 2, end: 6 }));
    assert!(!rx_big.is_match("xxk999yy"));

    // Multiline empty-line iteration matches Python `re.finditer(r"(?m)^$", "\n")`
    let rx_empty_line = Regex::new("(?m)^$").unwrap();
    let spans: Vec<(usize, usize)> = rx_empty_line
        .find_iter("\n")
        .map(|m| (m.start, m.end))
        .collect();
    assert_eq!(spans, vec![(0, 0), (1, 1)]);

    // Verify `is_match(s) == find(s).is_some()` across diverse patterns and inputs
    let pairs = [
        ("", ""),
        ("^$", ""),
        ("^$", "a"),
        ("a.*b", "a1b2b"),
        ("a.*?b", "a1b2b"),
        ("(a+)+b", "aaaaaaaaaaaa"),
        ("(a+)+b", "aaaaaaaaaaaab"),
        (r"\bword\b", "a word here"),
        (r"\bword\b", "awordhere"),
        ("(?i)[^a-z]", "AbCdEf"),
        ("(?i)[^a-z]", "AbCd1f"),
        (r"foo\Z", "foo\n"),
        (r"foo\z", "foo\n"),
    ];
    for (pat, txt) in pairs {
        let rx = Regex::new(pat).unwrap();
        assert_eq!(
            rx.is_match(txt),
            rx.find(txt).is_some(),
            "is_match/find mismatch for {pat:?} on {txt:?}"
        );
    }
}
