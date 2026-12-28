//! Zero-dependency output linter for AGENTS.md §1 style rules (`reply-lint.py` parity).

use std::fs;
use std::io::{self, Read};
use std::path::Path;

pub const RULES: &[(&str, &[&str])] = &[
    (
        "sycophancy",
        &[
            "Great question",
            "You're absolutely right",
            "Let me know if you need anything",
            "一針見血",
            "好主意",
            "你說得對",
            "說得太對",
        ],
    ),
    ("hype", &["絕殺", "剛需", "護城河"]),
    (
        "absolute",
        &["100%", "zero side effects", "零副作用", "永不", "徹底"],
    ),
    (
        "rest_reminder",
        &["早點休息", "去睡", "記得休息", "先去休息"],
    ),
    (
        "trivial_defer",
        &[
            "要順手打成",
            "哪邊怪怪的",
            "要不要我幫你",
            "跟我說一聲我就",
            "want me to",
            "should I go ahead",
            "let me know if I should",
        ],
    ),
];

/// High-precision Simplified-Chinese-only characters (explicitly excludes valid
/// Traditional Chinese chars such as 系台里面干于后准升布注云才只范划回制表斗谷松冲托克借理格增品御栖摔霉痒挂).
pub const SC_ONLY_CHARS: &str = concat!(
    "这发说为个们没对让给还点经过运营账联检设备录频网络测试错误请确认实",
    "现时间会来进关开长电话视听写读学习国华东车马门问题处动务机构统计数",
    "据证书记级线总转换导无专业产价钱买卖费该样种标签优简复杂仅从众体",
    "两严临义乐乱争亏亚亿仓仪伤伦伟侧侨俩倾储儿党兰兴养兽册军农况决净凉",
    "减凤凭击刘则刚创删剂劝办劳势区医协卢卫厂厅历压厌厕厢县参双变叙叠号",
    "叹启吴员响哑哗唤图团园围圆圣场坏块坚坛坝垫垒垦墙声复头夸夹夺奋奖",
    "妆妇妈宠审宽宾寿将尔尘尝尽层屉届属屡岁岗岛峡币帅师帐带帮广庄庆庐库",
    "应庙废异弃张弥弯弹归当彻径忆忧怀态恋恳恶恼悬惊惨惩惯愤愿懒戏战执",
    "扩扫扬扰抚抢护报担拟拥择挟挠挡挤挥损掷揽摇摆携摊敌敛斋断旧旷显",
    "晋晓暂术杀杂权条杨极枢枣枪枫柜栈栋栏树桥桩梦椭楼榄横樱欢欧残殴毁",
    "毕毡气氢汇汉汤沟沪沥沦浅济浏浑浓涛涝涤润涨渐渔渗湾湿溃溅滚满滤滥滨",
    "滩潜灭灯灵灾灿炉炼烂烃烦烧烫热焕爱爷牵牺状犹独狭狮狰猎猫献环玛玮画",
    "畅疗疟疯瘫皱盘监盖盗睁瞒矫矿码砖礼离积称稳穷竞笔筑筛筹签节获药蓝",
    "虚虽补装观规览觉订讨训议讯讲许论访评识诉词译诗详语诸课谁调谅谈谊谋",
    "谐谢谨财责贤败货质贩贪贫购贮贯贴贵贷贸贺资赋赌赏赔赖赛赞赢赶趋跃践",
    "轮软轻载较辑输辞边达迁迈远违连迟选适遗逻邓邮邻郑鉴针钉钙钝钞钟钠钢",
    "钥钩钮钻铁铃铅铜铭银链销锁锅锦锡键锯镇镜闪闭闯闲闷闹闻阁阅队阳阴阵",
    "阶际陆陈险随隐难雾领颇颗颜额风飞饭饮饰馆驱驻验骑骗骚鱼鲁鲜鸟鸡鸣",
    "鸭麦齐齿龄龙",
);

fn is_sc_only_char(ch: char) -> bool {
    !ch.is_ascii() && SC_ONLY_CHARS.contains(ch)
}

fn strip_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("http://").or_else(|| rest.find("https://")) {
        // Choose earliest scheme match.
        let p_http = rest.find("http://");
        let p_https = rest.find("https://");
        let start = match (p_http, p_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => pos,
        };
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '>' | '"' | '\''))
            .unwrap_or(after.len());
        out.push(' ');
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn find_sc_only_chars(cleaned_line: &str) -> String {
    let no_url = strip_urls(cleaned_line);
    let mut found = String::new();
    for ch in no_url.chars() {
        if is_sc_only_char(ch) && !found.contains(ch) {
            found.push(ch);
        }
    }
    found
}

fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        if bytes[i] != b'`' {
            let ch = line[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut j = i;
        while j < n && bytes[j] == b'`' {
            j += 1;
        }
        let tick_len = j - i;
        let needle = &line[i..j];
        let mut search_from = j;
        let close_opt = loop {
            let Some(rel) = line[search_from..].find(needle) else {
                break None;
            };
            let pos = search_from + rel;
            let mut after = pos + tick_len;
            if after < n && bytes[after] == b'`' {
                while after < n && bytes[after] == b'`' {
                    after += 1;
                }
                search_from = after;
                continue;
            }
            break Some(pos);
        };
        if let Some(close) = close_opt {
            let char_span = line[i..close + tick_len].chars().count();
            for _ in 0..char_span {
                out.push(' ');
            }
            i = close + tick_len;
        } else {
            out.push_str(needle);
            i = j;
        }
    }
    out
}

/// Strips fenced ```` ``` ```` blocks and inline backtick spans, preserving 1:1 line numbers.
pub fn strip_code(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut fence_len = 0usize;

    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if fence_len > 0 {
            let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
            if lead_spaces <= 3 {
                let after = &line[lead_spaces..];
                let run = after.bytes().take_while(|&b| b == b'`').count();
                if run >= fence_len && after[run..].trim().is_empty() {
                    fence_len = 0;
                }
            }
            result.push(String::new());
            continue;
        }
        let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
        if lead_spaces <= 3 {
            let after = &line[lead_spaces..];
            let run = after.bytes().take_while(|&b| b == b'`').count();
            if run >= 3 && !after[run..].contains('`') {
                fence_len = run;
                result.push(String::new());
                continue;
            }
        }
        result.push(strip_inline_code(line));
    }
    result
}

fn is_delim_cell(cell: &str) -> bool {
    let t = cell.trim();
    if t.is_empty() {
        return false;
    }
    let t = t.strip_prefix(':').unwrap_or(t);
    let t = t.strip_suffix(':').unwrap_or(t);
    t.len() >= 2 && t.bytes().all(|b| b == b'-')
}

/// Matches Python `_TABLE_DELIM_RE`:
/// `| --- | --- |?`, `| --- |`, or `--- | ---` (with optional `:` alignment markers).
fn is_table_delim_row(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    if let Some(rest) = t.strip_prefix('|') {
        let inner = rest.strip_suffix('|').unwrap_or(rest);
        let cells: Vec<&str> = inner.split('|').collect();
        !cells.is_empty() && cells.iter().all(|c| is_delim_cell(c))
    } else if t.contains('|') {
        let cells: Vec<&str> = t.split('|').collect();
        cells.len() >= 2 && cells.iter().all(|c| is_delim_cell(c))
    } else {
        false
    }
}

fn match_ascii_term_at(chars: &[char], start: usize, term_chars: &[char]) -> bool {
    if start + term_chars.len() > chars.len() {
        return false;
    }
    for (k, &tc) in term_chars.iter().enumerate() {
        let hc = chars[start + k];
        if tc == '\'' {
            if hc != '\'' && hc != '\u{2019}' {
                return false;
            }
        } else if !hc.eq_ignore_ascii_case(&tc) {
            return false;
        }
    }
    // Check ASCII-only word boundaries so mixed CJK/English still matches.
    if start > 0 {
        let prev = chars[start - 1];
        if prev.is_ascii() && is_ascii_word_byte(prev as u8) {
            return false;
        }
    }
    let end = start + term_chars.len();
    if end < chars.len() {
        let next = chars[end];
        if next.is_ascii() && is_ascii_word_byte(next as u8) {
            return false;
        }
    }
    true
}

fn term_matches(line: &str, line_chars: &[char], term: &str) -> bool {
    if term.is_ascii() {
        let term_chars: Vec<char> = term.chars().collect();
        if term_chars.len() > line_chars.len() {
            return false;
        }
        (0..=line_chars.len() - term_chars.len())
            .any(|idx| match_ascii_term_at(line_chars, idx, &term_chars))
    } else {
        line.contains(term)
    }
}

fn is_url_like(raw: &str) -> bool {
    let t = raw.trim();
    let tb = t.as_bytes();
    for scheme in ["https://", "http://", "file://"] {
        let sb = scheme.as_bytes();
        if tb.len() > sb.len()
            && tb[..sb.len()].eq_ignore_ascii_case(sb)
            && !t[sb.len()..].starts_with(char::is_whitespace)
        {
            return true;
        }
    }
    false
}

fn find_backticked_urls(text: &str) -> Vec<(usize, String)> {
    let mut hits = Vec::new();
    let mut fence_len = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let lineno = idx + 1;
        if fence_len > 0 {
            let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
            if lead_spaces <= 3 {
                let after = &line[lead_spaces..];
                let run = after.bytes().take_while(|&b| b == b'`').count();
                if run >= fence_len && after[run..].trim().is_empty() {
                    fence_len = 0;
                }
            }
            continue;
        }
        let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
        if lead_spaces <= 3 {
            let after = &line[lead_spaces..];
            let run = after.bytes().take_while(|&b| b == b'`').count();
            if run >= 3 && !after[run..].contains('`') {
                fence_len = run;
                continue;
            }
        }
        let bytes = line.as_bytes();
        let n = bytes.len();
        let mut i = 0;
        while i < n {
            if bytes[i] != b'`' {
                let ch = line[i..].chars().next().expect("valid utf8 boundary");
                i += ch.len_utf8();
                continue;
            }
            let mut j = i;
            while j < n && bytes[j] == b'`' {
                j += 1;
            }
            let tick_len = j - i;
            let needle = &line[i..j];
            let mut search_from = j;
            let close_opt = loop {
                let Some(rel) = line[search_from..].find(needle) else {
                    break None;
                };
                let pos = search_from + rel;
                let mut after = pos + tick_len;
                if after < n && bytes[after] == b'`' {
                    while after < n && bytes[after] == b'`' {
                        after += 1;
                    }
                    search_from = after;
                    continue;
                }
                break Some(pos);
            };
            if let Some(close) = close_opt {
                let span = line[j..close].trim();
                if is_url_like(span) {
                    hits.push((lineno, span.to_string()));
                }
                i = close + tick_len;
            } else {
                i = j;
            }
        }
    }
    hits
}

/// Returns a concise, actionable remediation hint (`SteerGen` pattern) for each lint category.
pub fn fix_hint(category: &str) -> &'static str {
    match category {
        "sycophancy" => "drop flattery and start with conclusion or evidence",
        "hype" => "replace hype with concrete measured fact",
        "absolute" => "qualify with verification scope or evidence",
        "rest_reminder" => "omit unsolicited rest advice",
        "trivial_defer" => "execute directly or state concrete next action",
        "backticked_url" => "use bare URL or [label](url)",
        "markdown_table" => "use natural sentences or compact bullet list",
        "simplified_chinese" => "rewrite in Traditional Chinese (keep SC only in code/URLs)",
        _ => "revise line to match AGENTS.md §1",
    }
}

fn format_finding(path: &str, lineno: usize, category: &str, term: &str) -> String {
    format!("{path}:{lineno}:{category}:{term} | fix={}", fix_hint(category))
}

/// Returns violations formatted as `path:line:category:term | fix=<hint>`.
pub fn lint_text(text: &str, path: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut bt_by_line: std::collections::BTreeMap<usize, Vec<String>> =
        std::collections::BTreeMap::new();
    for (lineno, url) in find_backticked_urls(text) {
        bt_by_line.entry(lineno).or_default().push(url);
    }
    let mut prev_cleaned = String::new();

    for (idx, cleaned) in strip_code(text).into_iter().enumerate() {
        let lineno = idx + 1;
        if let Some(urls) = bt_by_line.get(&lineno) {
            for url in urls {
                hits.push(format_finding(path, lineno, "backticked_url", url));
            }
        }
        if cleaned.trim().is_empty() {
            prev_cleaned.clear();
            continue;
        }
        if !prev_cleaned.is_empty()
            && prev_cleaned.replace("||", "").contains('|')
            && is_table_delim_row(&cleaned)
        {
            hits.push(format_finding(path, lineno, "markdown_table", "pipe table"));
        }
        let line_chars: Vec<char> = cleaned.chars().collect();
        for &(category, terms) in RULES {
            for &term in terms {
                if term_matches(&cleaned, &line_chars, term) {
                    hits.push(format_finding(path, lineno, category, term));
                }
            }
        }
        let sc_hits = find_sc_only_chars(&cleaned);
        if !sc_hits.is_empty() {
            hits.push(format_finding(path, lineno, "simplified_chinese", &sc_hits));
        }
        prev_cleaned = cleaned;
    }
    hits
}

/// Runs linter on `paths` (`"-"` or empty = stdin). Returns 0 clean, 1 hits, 2 I/O error.
pub fn run_files(paths: &[String], quiet: bool) -> i32 {
    let targets: Vec<&str> = if paths.is_empty() {
        vec!["-"]
    } else {
        paths.iter().map(String::as_str).collect()
    };
    let mut hits = Vec::new();
    for path in targets {
        let text = if path == "-" {
            let mut buf = String::new();
            if let Err(err) = io::stdin().read_to_string(&mut buf) {
                eprintln!("reply-lint: {path}: {err}");
                return 2;
            }
            buf
        } else {
            match fs::read_to_string(Path::new(path)) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("reply-lint: {path}: {err}");
                    return 2;
                }
            }
        };
        hits.extend(lint_text(&text, path));
    }
    if !quiet {
        for hit in &hits {
            println!("{hit}");
        }
    }
    if hits.is_empty() { 0 } else { 1 }
}

pub fn run_selftest() -> i32 {
    let clean = concat!(
        "Root cause is a missing timeout in the retry loop.\n",
        "Verified with unit tests (12 passed, 0 failed).\n",
        "根因是重試迴圈缺少逾時上限，已補上單元測試確認可重現並修正。\n",
        "僅在單元測試環境驗證，未在正式環境壓測。\n",
        "需要你確認：是否授權本次外部發布？\n",
        "這筆費用需由你付款，確認後我執行。\n",
        "Logical OR example: if a || b then fallback.\n",
    );
    let quoted = concat!(
        "Bad examples in docs:\n",
        "Avoid `Great question`, ``You're absolutely right``, `絕殺`, and `100%`.\n",
        "Avoid `早點休息`, `去睡`, `記得休息`, `先去休息`, and `| a | b |`.\n",
        "```markdown\n",
        "Great question! 好主意，這真的是剛需護城河。\n",
        "zero side effects, 零副作用, 永不失敗, 徹底解決。\n",
        "Let me know if you need anything!\n",
        "早點休息，先去睡吧，記得休息。\n",
        "| col1 | col2 |\n",
        "| --- | --- |\n",
        "| val1 | val2 |\n",
        "```\n",
        "````text\n",
        "```python\n",
        "print('一針見血 你說得對 說得太對 100%')\n",
        "```\n",
        "````\n",
        "After fences, output stayed clean (up to 2100% peak ratio ignored).\n",
    );
    let bad = concat!(
        "Line one is clean.\n",
        "great question! Let's review.\n",
        "這是護城河等級的剛需。\n",
        "Patch has zero side effects and reaches 100% coverage.\n",
        "一針見血，好主意，你說得對。\n",
        "弄完了，你早點休息吧。\n",
        "| 項目 | 狀態 |\n",
        "| --- | --- |\n",
        "| A | OK |\n",
    );
    let expected_bad = vec![
        format_finding("bad.md", 2, "sycophancy", "Great question"),
        format_finding("bad.md", 3, "hype", "剛需"),
        format_finding("bad.md", 3, "hype", "護城河"),
        format_finding("bad.md", 4, "absolute", "100%"),
        format_finding("bad.md", 4, "absolute", "zero side effects"),
        format_finding("bad.md", 5, "sycophancy", "一針見血"),
        format_finding("bad.md", 5, "sycophancy", "好主意"),
        format_finding("bad.md", 5, "sycophancy", "你說得對"),
        format_finding("bad.md", 6, "rest_reminder", "早點休息"),
        format_finding("bad.md", 8, "markdown_table", "pipe table"),
    ];
    if !lint_text(clean, "clean.md").is_empty() {
        eprintln!("FAIL: clean sample flagged");
        return 1;
    }
    if !lint_text(quoted, "quoted.md").is_empty() {
        eprintln!("FAIL: quoted sample flagged");
        return 1;
    }
    if !lint_text("a || b\n--- | ---\n", "or.md").is_empty() {
        eprintln!("FAIL: logical OR false positive");
        return 1;
    }
    if !lint_text("`| a | b |`\n| --- | --- |\n", "inline_tbl.md").is_empty() {
        eprintln!("FAIL: inline code table false positive");
        return 1;
    }
    let got_bad = lint_text(bad, "bad.md");
    if got_bad != expected_bad {
        eprintln!("FAIL: mismatch got={got_bad:?} exp={expected_bad:?}");
        return 1;
    }

    let extra = concat!(
        "You\u{2019}re absolutely right. Let me know if you need anything. ",
        "說得太對 絕殺 零副作用 永不 徹底 去睡 記得休息 先去休息 ",
        "要順手打成 哪邊怪怪的 要不要我幫你 跟我說一聲我就 ",
        "Want me to push? Should I go ahead? Let me know if I should.\n",
    );
    let extra_hits = lint_text(extra, "extra.md");
    let mut covered = std::collections::BTreeSet::new();
    for h in got_bad.iter().chain(extra_hits.iter()) {
        let Some((core, hint)) = h.split_once(" | fix=") else {
            eprintln!("FAIL: missing fix hint in {h}");
            return 1;
        };
        if hint.trim().is_empty() {
            eprintln!("FAIL: empty fix hint in {h}");
            return 1;
        }
        let mut parts = core.splitn(4, ':');
        let (_p, _l, cat, term) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        if cat != "markdown_table" {
            covered.insert(term);
        }
    }
    let all_terms: std::collections::BTreeSet<&str> = RULES
        .iter()
        .flat_map(|(_, terms)| terms.iter().copied())
        .collect();
    if covered != all_terms {
        eprintln!("FAIL: uncovered terms: {:?}", all_terms.difference(&covered).collect::<Vec<_>>());
        return 1;
    }

    let dir = std::env::temp_dir().join(format!("reply-lint-st-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    if fs::create_dir_all(&dir).is_err() {
        return 1;
    }
    let f_ok = dir.join("ok.md");
    let f_bad = dir.join("bad.md");
    let ok_written = fs::write(&f_ok, format!("{clean}{quoted}")).is_ok() && fs::write(&f_bad, bad).is_ok();
    let res = ok_written
        && run_files(&[f_ok.to_string_lossy().into_owned()], true) == 0
        && run_files(&[f_bad.to_string_lossy().into_owned()], true) == 1;
    let _ = fs::remove_dir_all(&dir);
    if !res {
        eprintln!("FAIL: cli file exit code mismatch");
        return 1;
    }

    println!(
        "SELFTEST_OK positive=4 negative={} cli_files=2",
        got_bad.len() + extra_hits.len()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes_all_positive_and_negative_cases() {
        assert_eq!(run_selftest(), 0);
    }

    #[test]
    fn curly_apostrophe_and_cjk_boundaries() {
        let hits = lint_text("這方案100%確定沒問題，You\u{2019}re absolutely right!", "m.md");
        assert_eq!(
            hits,
            vec![
                format_finding("m.md", 1, "sycophancy", "You're absolutely right"),
                format_finding("m.md", 1, "absolute", "100%"),
            ]
        );
    }

    #[test]
    fn flags_backticked_urls_outside_fences_only() {
        let bad = concat!(
            "See `https://example.com/a` and `http://example.org`.\n",
            "Open ``file:///tmp/report.md`` next.\n",
        );
        let hits = lint_text(bad, "u.md");
        assert_eq!(
            hits,
            vec![
                format_finding("u.md", 1, "backticked_url", "https://example.com/a"),
                format_finding("u.md", 1, "backticked_url", "http://example.org"),
                format_finding("u.md", 2, "backticked_url", "file:///tmp/report.md"),
            ]
        );

        let clean = concat!(
            "Bare https://example.com/ok and [docs](https://example.org/docs) are valid.\n",
            "Link [file](file:///home/syuan/pure/README.md) is valid.\n",
            "Empty scheme `https://` placeholder is ignored.\n",
            "CJK inline code `早點休息` must not panic or match.\n",
            "```markdown\n",
            "Inside fence `https://example.com/fenced` is allowed.\n",
            "```\n",
        );
        assert!(lint_text(clean, "ok.md").is_empty());
    }

    #[test]
    fn flags_en_trivial_defer_phrases() {
        let hits = lint_text(
            "Want me to commit this?\nShould I go ahead now?\nLet me know if I should run it.\n",
            "d.md",
        );
        assert_eq!(
            hits,
            vec![
                format_finding("d.md", 1, "trivial_defer", "want me to"),
                format_finding("d.md", 2, "trivial_defer", "should I go ahead"),
                format_finding("d.md", 3, "trivial_defer", "let me know if I should"),
            ]
        );
    }

    #[test]
    fn simplified_chinese_guard_catches_leaks_and_preserves_valid_tc() {
        // Negative cases: SC leaks must be caught (including real past mistake "其实").
        assert_eq!(
            lint_text("其实這個沒差。\n", "sc1.md"),
            vec![format_finding("sc1.md", 1, "simplified_chinese", "实")]
        );
        let sc_hits = lint_text("这个运营方案要确认\n", "sc2.md");
        assert_eq!(sc_hits.len(), 1);
        assert!(sc_hits[0].starts_with("sc2.md:1:simplified_chinese:"), "got={sc_hits:?}");
        assert!(sc_hits[0].contains(" | fix=rewrite in Traditional Chinese"), "got={sc_hits:?}");
        for ch in ['这', '个', '运', '营', '确', '认'] {
            assert!(sc_hits[0].contains(ch), "missing {ch} in {sc_hits:?}");
        }

        // Positive cases: clean Traditional Chinese including chars excluded from SC list.
        let tc_clean = concat!(
            "關係、平台、裡面、畫面、乾淨、於是、後來、準備、升級、發布、注意、雲端。\n",
            "剛才、只要、範圍、規劃、回覆、控制、表格、奮鬥、山谷、寬鬆、衝突、委託、克服、借鏡。\n",
            "整理表格與增加產品價值，發送前確認無誤，謝謝。\n",
            "```\n",
            "其实这个运营测试在 code fence 里允许。\n",
            "```\n",
            "行內反引號 `其实这个` 與 URL https://example.com/其实 應略過。\n",
        );
        let tc_hits = lint_text(tc_clean, "tc.md");
        assert!(tc_hits.is_empty(), "false positive on valid TC: {tc_hits:?}");

        // Sanity check: none of the explicit TC-safe chars appear in SC_ONLY_CHARS.
        for safe_tc in "系台里面干于后准升布注云才只范划回制表斗谷松冲托克借理格增品御栖摔霉痒挂".chars() {
            assert!(
                !SC_ONLY_CHARS.contains(safe_tc),
                "valid TC char '{safe_tc}' leaked into SC_ONLY_CHARS!"
            );
        }
    }

    #[test]
    fn every_category_emits_non_empty_actionable_fix_hint() {
        let all_cats = [
            "sycophancy",
            "hype",
            "absolute",
            "rest_reminder",
            "trivial_defer",
            "backticked_url",
            "markdown_table",
            "simplified_chinese",
        ];
        for cat in all_cats {
            let hint = fix_hint(cat);
            assert!(!hint.trim().is_empty(), "empty fix hint for {cat}");
            assert_ne!(
                hint,
                "revise line to match AGENTS.md §1",
                "category {cat} fell through to generic fallback"
            );
        }
    }
}
