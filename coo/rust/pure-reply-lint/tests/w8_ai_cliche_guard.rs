use pure_reply_lint::{fix_hint, lint_text_with_banned, run_selftest};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_home(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();
    let dir = base.join(format!(
        "pure-reply-lint-w8-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn ai_cliche_fix_hint_is_actionable_and_non_fallback() {
    let hint = fix_hint("ai_cliche");
    assert!(!hint.trim().is_empty(), "ai_cliche fix hint must be non-empty");
    assert_ne!(
        hint,
        "revise line to match AGENTS.md §1",
        "ai_cliche must have a dedicated actionable fix hint"
    );
}

#[test]
fn positive_clean_tc_prose_technical_parens_single_halves_and_code_pass() {
    let clean_samples = [
        // Normal direct Traditional Chinese status updates
        "根因是重試迴圈缺少逾時上限，已補上單元測試確認可重現並修正。\n",
        "已完成設定驗證，無異常日誌。\n",
        // Technical parentheticals (fullwidth, halfwidth, nested)
        "預設模型已鎖定（預設 Gemini Neon (XHigh)）。\n",
        "單元測試通過（58/58 PASS）。\n",
        "規則檔（本機限定，不進公開 git）已更新。\n",
        "結果正常（僅在單元測試驗證）。\n",
        "報表已產生（不含私網 IP）。\n",
        "連線失敗（原因：timeout 3s）。\n",
        "Verified with unit tests (12 passed, 0 failed).\n",
        "空括號（）與()皆不應誤報。\n",
        // Patronizing cue words OUTSIDE parentheses must NOT trigger parenthetical rule
        "這沒關係，先修 timeout。\n",
        "簡單來說就是 timeout 造成連線重設。\n",
        "白話來說是設定檔路徑打錯。\n",
        "別擔心這個警告，下面看根因。\n",
        "不用擔心相容性，已驗證單元測試。\n",
        "這很正常，重試後即恢復。\n",
        "換句話說，佇列已清空。\n",
        "意思就是沒有殘留程序。\n",
        "也就是說只需重載設定。\n",
        "小提醒功能已移除。\n",
        // Single-half sentences (never match without both prefix and suffix)
        "這不是網路問題，先看 log。\n",
        "而是另一件事先不處理。\n",
        "具備將檔案備份的功能。\n",
        "已將設定轉化為靜態檔案。\n",
        "無論如何先停掉這個 timer。\n",
        "所有節點皆已升級。\n",
        "反而是重啟後延遲下降 12ms。\n",
        "不靠記憶，而是靠程式守關。\n",
        // Cross-sentence splits across all 4 CJK sentence breaks
        "這不是主要問題。後面而是另一件事。\n",
        "這不是設定錯誤！而是看錯環境？\n",
        "這不是主要原因？後面而是權限問題。\n",
        "這不是主要原因；而是另開一張單處理。\n",
        "具備將設定備份的功能。明天再轉化為排程。\n",
        "無論如何先回滾。所有節點皆已檢查。\n",
        // Reversed order (suffix before prefix)
        "而是先停掉，後面不是這問題。\n",
        "轉化為設定後，仍具備將資料匯出的能力。\n",
        "皆已完成，無論前後順序。\n",
        // Inline backticks (single & double) and code inside parentheses
        "規則禁用 `不是…而是…`、`具備將…轉化為…`、`無論…皆…`、`溫馨提醒`、`貼心提醒`、`（別擔心）`。\n",
        "範例 ``這不是功能問題，而是架構債（這很正常）`` 應略過。\n",
        "註記（見 `別擔心` 字串）不應誤報。\n",
        // Fenced code blocks (3 and 4 backticks)
        concat!(
            "```markdown\n",
            "具備將複雜需求轉化為穩定系統\n",
            "這不是功能問題，而是架構債\n",
            "無論白天或深夜皆穩定運行\n",
            "溫馨提醒：記得更新\n",
            "貼心提醒你\n",
            "設定好了（別擔心，這很正常）\n",
            "```\n",
        ),
        concat!(
            "````text\n",
            "```\n",
            "這不是功能問題，而是架構債（簡單來說就是重啟）\n",
            "```\n",
            "````\n",
        ),
        // Bare URLs containing CJK, parens, or standalone/paired clichés (http, https, file)
        "參考 https://example.com/具備將A轉化為B 與 https://example.com/x_(別擔心)\n",
        "參考 https://example.com/x_（別擔心）\n",
        "參考 https://example.com/溫馨提醒 與 https://example.com/100%\n",
        "參考 file:///tmp/不是問題而是測試.txt 與 file:///tmp/溫馨提醒.md\n",
        "參考 file:///tmp/x_(別擔心)\n",
        // Long parenthetical (> 40 chars trimmed, 45 chars)
        "註記（這是明顯超過四十個字元的完整技術背景說明與排錯紀錄，而且這件事和目前重試參數設定完全沒關係）\n",
    ];

    for sample in clean_samples {
        let hits = lint_text_with_banned(sample, "clean.md", &[]);
        assert!(
            hits.is_empty(),
            "unexpected false positive on clean sample {sample:?}: {hits:?}"
        );
    }
}

#[test]
fn negative_paired_ai_templates_caught_with_fix_hint() {
    let cases = [
        ("具備將複雜需求轉化為穩定系統\n", "具備將…轉化為…"),
        ("這不是功能問題，而是架構債\n", "不是…而是…"),
        ("無論白天或深夜皆穩定運行\n", "無論…皆…"),
        // Gap == 0 literal still caught
        ("不是而是\n", "不是…而是…"),
        ("具備將轉化為\n", "具備將…轉化為…"),
        ("無論皆\n", "無論…皆…"),
        // Second clause matches after an unrelated first sentence
        ("這不是網路問題。這不是功能問題，而是架構債\n", "不是…而是…"),
    ];

    let expected_fix = format!(" | fix={}", fix_hint("ai_cliche"));
    for (sample, expected_term) in cases {
        let hits = lint_text_with_banned(sample, "pair.md", &[]);
        assert_eq!(
            hits,
            vec![format!("pair.md:1:ai_cliche:{expected_term}{expected_fix}")],
            "pair mismatch for sample {sample:?}"
        );
    }

    // Deduplication: multiple occurrences of the same pair on one line emit one hit.
    let dup = lint_text_with_banned("這不是A，而是B，也不是C，而是D\n", "dup.md", &[]);
    assert_eq!(
        dup,
        vec![format!("dup.md:1:ai_cliche:不是…而是…{expected_fix}")]
    );

    // Overlapping prefix: first `不是` exceeds 24-char gap, second `不是` is within gap.
    let overlap = format!("不是{}不是乙，而是丙\n", "甲".repeat(25));
    assert_eq!(
        lint_text_with_banned(&overlap, "ov.md", &[]),
        vec![format!("ov.md:1:ai_cliche:不是…而是…{expected_fix}")]
    );

    // Multiple distinct paired templates on one line emit all matches in deterministic order.
    let multi = "具備將需求轉化為系統，這不是小事，而是主線，無論日夜皆運行\n";
    assert_eq!(
        lint_text_with_banned(multi, "multi.md", &[]),
        vec![
            format!("multi.md:1:ai_cliche:具備將…轉化為…{expected_fix}"),
            format!("multi.md:1:ai_cliche:不是…而是…{expected_fix}"),
            format!("multi.md:1:ai_cliche:無論…皆…{expected_fix}"),
        ]
    );
}

#[test]
fn negative_standalone_corporate_cliches_caught_with_fix_hint() {
    let expected_fix = format!(" | fix={}", fix_hint("ai_cliche"));
    assert_eq!(
        lint_text_with_banned("溫馨提醒：記得更新\n", "c1.md", &[]),
        vec![format!("c1.md:1:ai_cliche:溫馨提醒{expected_fix}")]
    );
    assert_eq!(
        lint_text_with_banned("貼心提醒你先看這份清單\n", "c2.md", &[]),
        vec![format!("c2.md:1:ai_cliche:貼心提醒{expected_fix}")]
    );
}

#[test]
fn negative_patronizing_parentheticals_fullwidth_and_halfwidth_caught() {
    let expected_fix = format!(" | fix={}", fix_hint("ai_cliche"));

    // Multi-cue parenthetical reports both cues in deterministic order.
    assert_eq!(
        lint_text_with_banned("設定好了（別擔心，這很正常）\n", "p0.md", &[]),
        vec![
            format!("p0.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}"),
            format!("p0.md:1:ai_cliche:patronizing_parenthetical(這很正常){expected_fix}"),
        ]
    );

    let single_cue_cases = [
        ("已處理 (白話來說就是重啟)\n", "白話來說"),
        ("先這樣（小提醒：記得看 log）\n", "小提醒"),
        ("已完成（簡單來說就是快取）\n", "簡單來說"),
        ("已回滾（不用擔心資料遺失）\n", "不用擔心"),
        ("已重跑 (沒關係，這次過了)\n", "沒關係"),
        ("規則已改（換句話說就是收緊）\n", "換句話說"),
        ("流程調整 (意思就是自動重試)\n", "意思就是"),
        ("版本鎖定（也就是說不吃預設值）\n", "也就是說"),
        // Mixed-width parens evasion (both directions)
        ("設定好了（別擔心)\n", "別擔心"),
        ("設定好了(別擔心）\n", "別擔心"),
        // Stray or unclosed opposite-width delimiter inside enclosing parens (3-pass stack)
        ("設定好了（詳見 a) 別擔心）\n", "別擔心"),
        ("設定好了(詳見 a）別擔心)\n", "別擔心"),
        ("設定好了（別擔心 (foo）\n", "別擔心"),
        ("設定好了(別擔心（foo)\n", "別擔心"),
    ];

    for (sample, cue) in single_cue_cases {
        let hits = lint_text_with_banned(sample, "p.md", &[]);
        assert_eq!(
            hits,
            vec![format!("p.md:1:ai_cliche:patronizing_parenthetical({cue}){expected_fix}")],
            "parenthetical mismatch for {sample:?}"
        );
    }

    // Deduplication: same cue repeated in two parentheticals on the same line emits once.
    let dup = lint_text_with_banned("好了（別擔心），再試（別擔心）\n", "pdup.md", &[]);
    assert_eq!(
        dup,
        vec![format!("pdup.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}")]
    );
}

#[test]
fn evasion_cjk_spaces_zero_width_combining_and_kangxi_caught() {
    let expected_fix = format!(" | fix={}", fix_hint("ai_cliche"));
    let cases = [
        // CJK spaces & ideographic space
        ("不 是 問題，而 是 設定\n", "不是…而是…"),
        ("具 備 將 需求 轉 化 為 系統\n", "具備將…轉化為…"),
        ("無 論 早晚 皆 正常\n", "無論…皆…"),
        ("設定好了（別 擔 心）\n", "patronizing_parenthetical(別擔心)"),
        ("溫 馨 提 醒：記得確認\n", "溫馨提醒"),
        ("貼\u{3000}心提醒\n", "貼心提醒"),
        // Zero-width space / soft hyphen / combining mark / variation selector
        ("溫\u{200b}馨提醒：記得更新\n", "溫馨提醒"),
        ("貼\u{00ad}心\u{0301}提醒\n", "貼心提醒"),
        ("這不是問題，\u{200b}而是設定\n", "不是…而是…"),
        ("設定好了（別\u{200b}擔\u{fe0f}心）\n", "patronizing_parenthetical(別擔心)"),
        // Kangxi radicals: U+2F7D (而), U+2F3C (心), U+2F69 (白)
        ("這不是問題，\u{2f7d}是設定\n", "不是…而是…"),
        ("設定好了（別擔\u{2f3c}）\n", "patronizing_parenthetical(別擔心)"),
        ("已處理 (\u{2f69}話來說就是重啟)\n", "patronizing_parenthetical(白話來說)"),
        ("貼\u{2f3c}提醒\n", "貼心提醒"),
    ];

    for (sample, term) in cases {
        let hits = lint_text_with_banned(sample, "ev.md", &[]);
        assert_eq!(
            hits,
            vec![format!("ev.md:1:ai_cliche:{term}{expected_fix}")],
            "evasion missed for {sample:?}"
        );
    }

    // Space-padding evasion inside parens (>40 raw chars, <=40 compact chars) must not bypass.
    for padded in [
        format!("設定好了（別{}擔心）\n", " ".repeat(38)),
        format!("設定好了（別{}擔心）\n", "\u{3000}".repeat(40)),
    ] {
        assert_eq!(
            lint_text_with_banned(&padded, "pad.md", &[]),
            vec![format!(
                "pad.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}"
            )],
            "space-padding evasion bypassed: {padded:?}"
        );
    }
}

#[test]
fn url_fullwidth_cjk_delimiters_and_file_scheme_do_not_swallow_prose() {
    let expected_ai_fix = format!(" | fix={}", fix_hint("ai_cliche"));
    let expected_sc_fix = format!(" | fix={}", fix_hint("simplified_chinese"));

    let cases = [
        ("https://example.com，溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("https://example.com。溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("https://example.com；溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("https://example.com！溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("https://example.com？溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("https://example.com、溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("見「https://example.com」溫馨提醒\n", "ai_cliche", "溫馨提醒", &expected_ai_fix),
        ("見『https://example.com』這不是問題，而是設定\n", "ai_cliche", "不是…而是…", &expected_ai_fix),
        ("見【https://example.com】貼心提醒\n", "ai_cliche", "貼心提醒", &expected_ai_fix),
        ("見《https://example.com》無論日夜皆正常\n", "ai_cliche", "無論…皆…", &expected_ai_fix),
        ("（參考 https://example.com/a）這不是問題，而是設定\n", "ai_cliche", "不是…而是…", &expected_ai_fix),
        ("（見 https://example.com，別擔心）\n", "ai_cliche", "patronizing_parenthetical(別擔心)", &expected_ai_fix),
        ("file:///tmp/a.txt，這不是問題，而是設定\n", "ai_cliche", "不是…而是…", &expected_ai_fix),
        ("https://example.com，其实\n", "simplified_chinese", "实", &expected_sc_fix),
    ];

    for (sample, cat, term, fix) in cases {
        let hits = lint_text_with_banned(sample, "url.md", &[]);
        assert_eq!(
            hits,
            vec![format!("url.md:1:{cat}:{term}{fix}")],
            "URL delimiter regression failed for {sample:?}"
        );
    }
}

#[test]
fn boundary_gaps_paren_lengths_nested_unclosed_and_multibyte_safety() {
    let expected_fix = format!(" | fix={}", fix_hint("ai_cliche"));

    // Paired gap exact max vs max+1
    let g24 = "甲".repeat(24);
    let g25 = "甲".repeat(25);
    let g20 = "甲".repeat(20);
    let g21 = "甲".repeat(21);

    assert_eq!(
        lint_text_with_banned(&format!("具備將{g24}轉化為\n"), "b.md", &[]),
        vec![format!("b.md:1:ai_cliche:具備將…轉化為…{expected_fix}")]
    );
    assert!(lint_text_with_banned(&format!("具備將{g25}轉化為\n"), "b.md", &[]).is_empty());

    assert_eq!(
        lint_text_with_banned(&format!("不是{g24}而是\n"), "b.md", &[]),
        vec![format!("b.md:1:ai_cliche:不是…而是…{expected_fix}")]
    );
    assert!(lint_text_with_banned(&format!("不是{g25}而是\n"), "b.md", &[]).is_empty());

    assert_eq!(
        lint_text_with_banned(&format!("無論{g20}皆\n"), "b.md", &[]),
        vec![format!("b.md:1:ai_cliche:無論…皆…{expected_fix}")]
    );
    assert!(lint_text_with_banned(&format!("無論{g21}皆\n"), "b.md", &[]).is_empty());

    // Parenthetical trimmed char length exact 40 vs 41 (and whitespace padding around 40)
    let pad37 = "甲".repeat(37);
    let pad38 = "甲".repeat(38);
    assert_eq!(
        lint_text_with_banned(&format!("註（別擔心{pad37}）\n"), "p40.md", &[]),
        vec![format!("p40.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}")]
    );
    assert_eq!(
        lint_text_with_banned(&format!("註（   別擔心{pad37}   ）\n"), "p40sp.md", &[]),
        vec![format!("p40sp.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}")]
    );
    assert!(lint_text_with_banned(&format!("註（別擔心{pad38}）\n"), "p41.md", &[]).is_empty());

    // Unclosed, unopened, mismatched, nested, and 4-byte UTF-8 panic safety
    assert!(lint_text_with_banned("（別擔心\n", "u1.md", &[]).is_empty());
    assert!(lint_text_with_banned("別擔心）\n", "u2.md", &[]).is_empty());
    assert!(lint_text_with_banned(")))(((\n", "u3.md", &[]).is_empty());
    assert_eq!(
        lint_text_with_banned("(foo (別擔心))\n", "n1.md", &[]),
        vec![format!("n1.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}")]
    );
    assert_eq!(
        lint_text_with_banned("已完成（別擔心，詳見 log (v2)）\n", "n2.md", &[]),
        vec![format!("n2.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}")]
    );
    assert_eq!(
        lint_text_with_banned("測試 🚀（🔥（別擔心）𠀀）\n", "utf8.md", &[]),
        vec![format!("utf8.md:1:ai_cliche:patronizing_parenthetical(別擔心){expected_fix}")]
    );
}

#[test]
fn cli_and_selftest_enforce_ai_cliche_end_to_end() {
    assert_eq!(run_selftest(), 0);

    let bin = env!("CARGO_BIN_EXE_reply-lint");
    let home = temp_home("cli");

    let run_stdin = |input: &str| {
        let mut child = Command::new(bin)
            .arg("-")
            .env("HOME", &home)
            .env_remove("PURE_BANNED_TERMS_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn reply-lint");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let bad = run_stdin("這不是功能問題，而是架構債（別擔心）\n");
    assert_eq!(bad.status.code(), Some(1));
    let out = String::from_utf8_lossy(&bad.stdout);
    assert!(out.contains(":ai_cliche:不是…而是… | fix="), "out={out}");
    assert!(
        out.contains(":ai_cliche:patronizing_parenthetical(別擔心) | fix="),
        "out={out}"
    );

    let ok = run_stdin("已套用設定（預設 Gemini Neon (XHigh)），測試通過（58/58 PASS）。\n");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "unexpected CLI false positive: {}",
        String::from_utf8_lossy(&ok.stdout)
    );

    let _ = fs::remove_dir_all(&home);
}
