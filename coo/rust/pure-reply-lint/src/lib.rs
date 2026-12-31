//! Zero-dependency output linter for AGENTS.md §1 style rules (`reply-lint.py` parity).

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Optional out-of-git banned term loaded from `~/.config/pure/banned-terms.json`
/// (or `PURE_BANNED_TERMS_FILE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannedTerm {
    pub term: String,
    pub replacement: String,
    pub rule: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BannedTermsSource {
    Default(PathBuf),
    Explicit(PathBuf),
}

pub fn resolve_banned_terms_source_checked() -> Result<Option<BannedTermsSource>, String> {
    if let Ok(raw) = env::var("PURE_BANNED_TERMS_FILE") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("PURE_BANNED_TERMS_FILE is set but empty".to_string());
        }
        return Ok(Some(BannedTermsSource::Explicit(PathBuf::from(trimmed))));
    }
    let Ok(home) = env::var("HOME") else {
        return Ok(None);
    };
    Ok(Some(BannedTermsSource::Default(
        PathBuf::from(home).join(".config/pure/banned-terms.json"),
    )))
}

pub fn resolve_banned_terms_path_checked() -> Result<Option<PathBuf>, String> {
    Ok(resolve_banned_terms_source_checked()?.map(|src| match src {
        BannedTermsSource::Default(p) | BannedTermsSource::Explicit(p) => p,
    }))
}

pub fn resolve_banned_terms_path() -> Option<PathBuf> {
    resolve_banned_terms_path_checked().ok().flatten()
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid \\u escape".to_string())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| format!("invalid hex escape '\\u{s}'"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "truncated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired high surrogate in \\u escape".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in \\u escape".to_string());
                            }
                            let cp = 0x10000
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid unicode scalar value".to_string())?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid unicode code point".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("unsupported escape '\\{}'", other as char)),
                }
            } else if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x} in string"));
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid utf-8 in json string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected eof in string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated json string".to_string())
    }

    fn parse_entry(&mut self) -> Result<BannedTerm, String> {
        if self.peek() != Some(b'{') {
            return Err(format!("expected '{{' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut term: Option<String> = None;
        let mut replacement = String::new();
        let mut rule = "banned_term".to_string();
        let mut reason = String::new();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Err("banned term entry missing required 'term'".to_string());
        }
        loop {
            let key = self.parse_string()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key '{key}' at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_string()?;
            match key.as_str() {
                "term" => term = Some(val),
                "replacement" => replacement = val,
                "rule" => {
                    let r = val.trim();
                    if !r.is_empty() {
                        rule = r.to_string();
                    }
                }
                "reason" => reason = val.trim().to_string(),
                other => return Err(format!("unknown banned term field '{other}'")),
            }
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
        let Some(t) = term.filter(|s| !s.trim().is_empty()) else {
            return Err("banned term entry requires non-empty string 'term'".to_string());
        };
        Ok(BannedTerm {
            term: t,
            replacement,
            rule,
            reason,
        })
    }
}

/// Parses JSON array of `{"term": "...", "replacement": "...", "rule": "...", "reason": "..."}` entries.
pub fn parse_banned_terms_json(raw: &str) -> Result<Vec<BannedTerm>, String> {
    let mut cur = JsonCursor::new(raw);
    if cur.peek() != Some(b'[') {
        return Err("expected top-level JSON array".to_string());
    }
    cur.pos += 1;
    let mut out = Vec::new();
    if cur.peek() == Some(b']') {
        cur.pos += 1;
        if cur.peek().is_some() {
            return Err("trailing tokens after JSON array".to_string());
        }
        return Ok(out);
    }
    loop {
        out.push(cur.parse_entry()?);
        match cur.peek() {
            Some(b',') => cur.pos += 1,
            Some(b']') => {
                cur.pos += 1;
                break;
            }
            _ => return Err(format!("expected ',' or ']' at byte {}", cur.pos)),
        }
    }
    if cur.peek().is_some() {
        return Err("trailing tokens after JSON array".to_string());
    }
    Ok(out)
}

/// Loads banned terms from `path`.
/// Why: explicit overrides (`required=true`) must fail closed on missing/directory/empty files
/// so typos or cleared paths never silently disable the guard, while default absence skips cleanly.
pub fn load_banned_terms_from_checked_mode(
    path: &Path,
    required: bool,
) -> Result<Vec<BannedTerm>, String> {
    if path.is_dir() {
        return Err(format!(
            "banned-terms {} is a directory",
            path.display()
        ));
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound && !required => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!("cannot read banned-terms {}: {err}", path.display()));
        }
    };
    if raw.trim().is_empty() {
        return Err(format!("banned-terms {} is empty", path.display()));
    }
    parse_banned_terms_json(&raw)
        .map_err(|err| format!("invalid banned-terms {}: {err}", path.display()))
}

/// Loads optional banned terms from `path`. Absent file returns `Ok(vec![])`;
/// empty, directory, read, or parse errors return `Err` so callers can fail closed (`rc=2`).
pub fn load_banned_terms_from_checked(path: &Path) -> Result<Vec<BannedTerm>, String> {
    load_banned_terms_from_checked_mode(path, false)
}

/// Loads required banned terms from `path`. Missing, directory, empty, or malformed files return `Err`.
pub fn load_banned_terms_from_required(path: &Path) -> Result<Vec<BannedTerm>, String> {
    load_banned_terms_from_checked_mode(path, true)
}

/// Loads optional banned terms from `path`, skipping cleanly when the file is absent.
pub fn load_banned_terms_from(path: &Path) -> Vec<BannedTerm> {
    match load_banned_terms_from_checked(path) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("reply-lint: warning: {err}");
            Vec::new()
        }
    }
}

/// Loads banned terms from explicit `PURE_BANNED_TERMS_FILE` (fail-closed if missing/empty/dir/bad)
/// or default `~/.config/pure/banned-terms.json` (absent skips cleanly; empty/dir/bad fails closed).
pub fn load_banned_terms_checked() -> Result<Vec<BannedTerm>, String> {
    let Some(src) = resolve_banned_terms_source_checked()? else {
        return Ok(Vec::new());
    };
    match src {
        BannedTermsSource::Explicit(path) => load_banned_terms_from_checked_mode(&path, true),
        BannedTermsSource::Default(path) => load_banned_terms_from_checked_mode(&path, false),
    }
}

/// Loads strictly from default `~/.config/pure/banned-terms.json`, ignoring `PURE_BANNED_TERMS_FILE`.
/// Why: `pure-discord` must not let a runtime env var swap in an empty/permissive banned-terms file.
pub fn load_default_banned_terms_checked() -> Result<Vec<BannedTerm>, String> {
    let Ok(home) = env::var("HOME") else {
        return Ok(Vec::new());
    };
    load_banned_terms_from_checked_mode(&PathBuf::from(home).join(".config/pure/banned-terms.json"), false)
}

/// Loads optional banned terms from `PURE_BANNED_TERMS_FILE` or `~/.config/pure/banned-terms.json`.
pub fn load_banned_terms() -> Vec<BannedTerm> {
    match load_banned_terms_checked() {
        Ok(v) => v,
        Err(err) => {
            eprintln!("reply-lint: warning: {err}");
            Vec::new()
        }
    }
}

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
    ("ai_cliche", &["溫馨提醒", "貼心提醒"]),
];

/// Paired AI-template constructions: `(canonical_label, prefix, suffix, max_char_gap)`.
pub const AI_TEMPLATE_PAIRS: &[(&str, &str, &str, usize)] = &[
    ("具備將…轉化為…", "具備將", "轉化為", 24),
    ("不是…而是…", "不是", "而是", 24),
    ("無論…皆…", "無論", "皆", 20),
];

/// Patronizing / lecturing cues forbidden inside short parenthetical asides (`（...）` / `(...)`).
pub const PATRONIZING_PAREN_CUES: &[&str] = &[
    "別擔心",
    "不用擔心",
    "這很正常",
    "沒關係",
    "小提醒",
    "白話來說",
    "簡單來說",
    "換句話說",
    "意思就是",
    "也就是說",
];

/// Maximum trimmed char length for a parenthetical span inspected for patronizing cues.
pub const PATRONIZING_PAREN_MAX_CHARS: usize = 40;

fn is_sentence_break(ch: char) -> bool {
    matches!(ch, '。' | '！' | '？' | '；' | '\n')
}

fn clause_matches_pair(
    clause: &[char],
    prefix: &[char],
    suffix: &[char],
    max_gap: usize,
) -> bool {
    if prefix.is_empty() || suffix.is_empty() || clause.len() < prefix.len() + suffix.len() {
        return false;
    }
    for i in 0..=clause.len() - prefix.len() {
        if !clause[i..].starts_with(prefix) {
            continue;
        }
        let after_prefix = i + prefix.len();
        if after_prefix + suffix.len() > clause.len() {
            break;
        }
        let max_suffix_start = after_prefix
            .saturating_add(max_gap)
            .min(clause.len() - suffix.len());
        if (after_prefix..=max_suffix_start).any(|j| clause[j..].starts_with(suffix)) {
            return true;
        }
    }
    false
}

/// Finds paired AI-template constructions within the same CJK sentence clause.
/// Expects URLs already stripped by caller (`strip_urls`).
/// Why: compacting whitespace/evasion chars catches CJK space & Cf evasion while sentence splitting
/// prevents false positives across unrelated sentences.
fn find_ai_template_pairs(no_url_line: &str) -> Vec<&'static str> {
    let compact = strip_whitespace_and_cf(no_url_line);
    let clauses: Vec<Vec<char>> = compact
        .split(is_sentence_break)
        .filter(|c| !c.is_empty())
        .map(|c| c.chars().collect())
        .collect();
    if clauses.is_empty() {
        return Vec::new();
    }
    let mut matched = Vec::new();
    for &(label, prefix, suffix, max_gap) in AI_TEMPLATE_PAIRS {
        let prefix_chars: Vec<char> = prefix.chars().collect();
        let suffix_chars: Vec<char> = suffix.chars().collect();
        if clauses
            .iter()
            .any(|clause| clause_matches_pair(clause, &prefix_chars, &suffix_chars, max_gap))
        {
            matched.push(label);
        }
    }
    matched
}

/// Extracts matched parenthetical spans (`（...）` and `(...)`) safely on UTF-8 boundaries.
/// Why: runs three O(n) stack passes — unified LIFO (mixed-width), strict fullwidth `（...）`,
/// and strict halfwidth `(...)` — and deduplicates `(start, end)` spans so stray or unclosed
/// opposite-width delimiters cannot prematurely truncate an enclosing parenthetical.
fn extract_parenthetical_spans(line: &str) -> Vec<&str> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut seen: std::collections::BTreeSet<(usize, usize)> = std::collections::BTreeSet::new();

    let mut push_range = |start: usize, end: usize| {
        if start <= end && seen.insert((start, end)) {
            ranges.push((start, end));
        }
    };

    // Pass (a): unified LIFO stack (`(`/`（` <-> nearest `)`/`）`).
    let mut stack: Vec<usize> = Vec::new();
    for (byte_idx, ch) in line.char_indices() {
        match ch {
            '(' | '（' => stack.push(byte_idx + ch.len_utf8()),
            ')' | '）' => {
                if let Some(start) = stack.pop() {
                    push_range(start, byte_idx);
                }
            }
            _ => {}
        }
    }

    // Pass (b): strict fullwidth `（` <-> `）` stack (immune to stray `)` or unclosed `(` inside).
    stack.clear();
    for (byte_idx, ch) in line.char_indices() {
        match ch {
            '（' => stack.push(byte_idx + ch.len_utf8()),
            '）' => {
                if let Some(start) = stack.pop() {
                    push_range(start, byte_idx);
                }
            }
            _ => {}
        }
    }

    // Pass (c): strict halfwidth `(` <-> `)` stack (symmetric).
    stack.clear();
    for (byte_idx, ch) in line.char_indices() {
        match ch {
            '(' => stack.push(byte_idx + ch.len_utf8()),
            ')' => {
                if let Some(start) = stack.pop() {
                    push_range(start, byte_idx);
                }
            }
            _ => {}
        }
    }

    ranges
        .into_iter()
        .map(|(start, end)| &line[start..end])
        .collect()
}

/// Finds patronizing parenthetical cues in short parenthetical spans.
/// Expects URLs already stripped by caller (`strip_urls`).
/// Why: measures length AFTER `strip_whitespace_and_cf` so space/Cf padding cannot evade the 40-char cap.
fn find_patronizing_parentheticals(no_url_line: &str) -> Vec<&'static str> {
    let mut matched = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for span in extract_parenthetical_spans(no_url_line) {
        let compact = strip_whitespace_and_cf(span);
        if compact.is_empty() || compact.chars().count() > PATRONIZING_PAREN_MAX_CHARS {
            continue;
        }
        for &cue in PATRONIZING_PAREN_CUES {
            if compact.contains(cue) && seen.insert(cue) {
                matched.push(cue);
            }
        }
    }
    matched
}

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

fn find_earliest_url_scheme(s: &str) -> Option<usize> {
    // Why: ASCII-only lowercasing preserves UTF-8 byte offsets 1:1 while matching `is_url_like`.
    let lower = s.to_ascii_lowercase();
    ["http://", "https://", "file://"]
        .into_iter()
        .filter_map(|scheme| lower.find(scheme))
        .min()
}

fn strip_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = find_earliest_url_scheme(rest) {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        // Why: stop on fullwidth CJK closing/clause delimiters (keep `（`/`(` excluded so
        // URLs like `https://example.com/x_（別擔心）` stay 0-FP) so trailing CJK prose is never swallowed.
        let end = after
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        ')' | ']'
                            | '>'
                            | '"'
                            | '\''
                            | '）'
                            | '，'
                            | '。'
                            | '；'
                            | '！'
                            | '？'
                            | '、'
                            | '」'
                            | '』'
                            | '】'
                            | '》'
                    )
            })
            .unwrap_or(after.len());
        out.push(' ');
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn find_sc_only_chars(no_url_line: &str) -> String {
    let mut found = String::new();
    for ch in no_url_line.chars() {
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

fn is_cf_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn is_evasion_ignorable(ch: char) -> bool {
    is_cf_format_char(ch)
        || matches!(
            ch,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FE20}'..='\u{FE2F}'
                | '\u{FFA0}'
        )
}

const KANGXI_RADICALS_NFKC: &str = concat!(
    "一丨丶丿乙亅二亠人儿入八冂冖冫几凵刀力勹匕匚匸十卜卩厂厶又口囗土",
    "士夂夊夕大女子宀寸小尢尸屮山巛工己巾干幺广廴廾弋弓彐彡彳心戈戶手",
    "支攴文斗斤方无日曰月木欠止歹殳毋比毛氏气水火爪父爻爿片牙牛犬玄玉",
    "瓜瓦甘生用田疋疒癶白皮皿目矛矢石示禸禾穴立竹米糸缶网羊羽老而耒耳",
    "聿肉臣自至臼舌舛舟艮色艸虍虫血行衣襾見角言谷豆豕豸貝赤走足身車辛",
    "辰辵邑酉釆里金長門阜隶隹雨靑非面革韋韭音頁風飛食首香馬骨高髟鬥鬯",
    "鬲鬼魚鳥鹵鹿麥麻黃黍黑黹黽鼎鼓鼠鼻齊齒龍龜龠",
);

fn normalize_kangxi(ch: char) -> char {
    let cp = ch as u32;
    if (0x2F00..=0x2FD5).contains(&cp) {
        return KANGXI_RADICALS_NFKC
            .chars()
            .nth((cp - 0x2F00) as usize)
            .unwrap_or(ch);
    }
    ch
}

/// Strips Unicode `Cf`/combining/variation/blank-filler chars and folds Kangxi radicals + fullwidth ASCII.
pub fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_evasion_ignorable(ch) {
            continue;
        }
        let ch = normalize_kangxi(ch);
        let mapped = match ch {
            '\u{FF10}'..='\u{FF19}' => char::from_u32('0' as u32 + (ch as u32 - 0xFF10)).unwrap_or(ch),
            '\u{FF05}' => '%',
            '\u{FF21}'..='\u{FF3A}' => char::from_u32('A' as u32 + (ch as u32 - 0xFF21)).unwrap_or(ch),
            '\u{FF41}'..='\u{FF5A}' => char::from_u32('a' as u32 + (ch as u32 - 0xFF41)).unwrap_or(ch),
            '\u{3000}' => ' ',
            other => other,
        };
        out.push(mapped);
    }
    out
}

/// Collapses all Unicode whitespace (incl. NBSP, ideographic space) immediately before `%` after digits.
fn fold_percent_spaces(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        out.push(ch);
        if ch.is_ascii_digit() {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j > i + 1 && j < chars.len() && chars[j] == '%' {
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn contains_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c as u32,
            0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2A6DF
        )
    })
}

fn strip_whitespace_and_cf(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_whitespace() && !is_evasion_ignorable(c))
        .map(normalize_kangxi)
        .collect()
}

fn is_inline_md_marker(c: char) -> bool {
    matches!(c, '*' | '_' | '`' | '~')
}

/// Builds a compacted string and per-char 1-indexed line table for cross-line / markdown banned-term checks.
fn compact_for_banned_scan(text: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(text.len());
    let mut lines = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx + 1;
        for ch in normalize_text(raw_line).chars() {
            if ch.is_whitespace() || is_inline_md_marker(ch) {
                continue;
            }
            out.push(ch);
            lines.push(lineno);
        }
    }
    (out, lines)
}

/// Strips fenced ```` ``` ```` blocks while preserving inline backticks (1:1 line numbers).
pub fn strip_fenced_blocks(text: &str) -> Vec<Option<String>> {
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
            result.push(None);
            continue;
        }
        let lead_spaces = line.bytes().take_while(|&b| b == b' ').count();
        if lead_spaces <= 3 {
            let after = &line[lead_spaces..];
            let run = after.bytes().take_while(|&b| b == b'`').count();
            if run >= 3 && !after[run..].contains('`') {
                fence_len = run;
                result.push(None);
                continue;
            }
        }
        result.push(Some(line.to_string()));
    }
    result
}

/// Strips fenced ```` ``` ```` blocks and inline backtick spans, preserving 1:1 line numbers.
pub fn strip_code(text: &str) -> Vec<String> {
    strip_fenced_blocks(text)
        .into_iter()
        .map(|opt| opt.map_or_else(String::new, |ln| strip_inline_code(&ln)))
        .collect()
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
    } else if line.contains(term) {
        true
    } else if contains_cjk(term) {
        let compact_line = strip_whitespace_and_cf(line);
        let compact_term = strip_whitespace_and_cf(term);
        !compact_term.is_empty() && compact_line.contains(&compact_term)
    } else {
        false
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
        "ai_cliche" => "replace AI template phrasing with direct factual prose",
        _ => "revise line to match AGENTS.md §1",
    }
}

fn format_finding(path: &str, lineno: usize, category: &str, term: &str) -> String {
    format!("{path}:{lineno}:{category}:{term} | fix={}", fix_hint(category))
}

fn format_banned_finding(path: &str, lineno: usize, entry: &BannedTerm) -> String {
    let base = if entry.replacement.is_empty() {
        format!(
            "{path}:{lineno}:{}:{} | fix=remove banned term",
            entry.rule, entry.term
        )
    } else {
        format!(
            "{path}:{lineno}:{}:{} | fix=replace with '{}'",
            entry.rule, entry.term, entry.replacement
        )
    };
    if entry.reason.is_empty() {
        base
    } else {
        format!("{base} | reason={}", entry.reason)
    }
}

/// Returns violations formatted as `path:line:category:term | fix=<hint>`, using explicit `banned` entries.
pub fn lint_text_with_banned(text: &str, path: &str, banned: &[BannedTerm]) -> Vec<String> {
    let mut hits = Vec::new();
    let mut bt_by_line: std::collections::BTreeMap<usize, Vec<String>> =
        std::collections::BTreeMap::new();
    for (lineno, url) in find_backticked_urls(text) {
        bt_by_line.entry(lineno).or_default().push(url);
    }
    let mut prev_cleaned = String::new();
    let mut prev_lineno = 0usize;
    let mut seen_banned: std::collections::BTreeSet<(usize, usize)> =
        std::collections::BTreeSet::new();

    // Why: check banned-terms BEFORE strip_fenced_blocks so fenced blocks cannot bypass owner bans.
    if !banned.is_empty() {
        for (idx, raw_line) in text.lines().enumerate() {
            let lineno = idx + 1;
            let raw_norm = normalize_text(raw_line.strip_suffix('\r').unwrap_or(raw_line));
            let raw_chars: Vec<char> = raw_norm.chars().collect();
            for (e_idx, entry) in banned.iter().enumerate() {
                let norm_term = normalize_text(&entry.term);
                if term_matches(&raw_norm, &raw_chars, &norm_term)
                    && seen_banned.insert((lineno, e_idx))
                {
                    hits.push(format_banned_finding(path, lineno, entry));
                }
            }
        }
        // Also match CJK banned terms split across newlines or inline markdown markers (`**`, `_`, `` ` ``, `~`).
        let (compact_txt, compact_lines) = compact_for_banned_scan(text);
        for (e_idx, entry) in banned.iter().enumerate() {
            let norm_term = normalize_text(&entry.term);
            if !contains_cjk(&norm_term) {
                continue;
            }
            let compact_term: String = norm_term
                .chars()
                .filter(|&c| !c.is_whitespace() && !is_inline_md_marker(c))
                .collect();
            if compact_term.is_empty() {
                continue;
            }
            if let Some(byte_pos) = compact_txt.find(&compact_term) {
                let char_pos = compact_txt[..byte_pos].chars().count();
                let lineno = compact_lines.get(char_pos).copied().unwrap_or(1);
                if seen_banned.insert((lineno, e_idx)) {
                    hits.push(format_banned_finding(path, lineno, entry));
                }
            }
        }
    }

    let fenced_lines = strip_fenced_blocks(text);
    for (idx, fenced_opt) in fenced_lines.into_iter().enumerate() {
        let lineno = idx + 1;
        if let Some(urls) = bt_by_line.get(&lineno) {
            for url in urls {
                hits.push(format_finding(path, lineno, "backticked_url", url));
            }
        }
        let Some(raw_un_fenced) = fenced_opt else {
            prev_cleaned.clear();
            prev_lineno = 0;
            continue;
        };
        let cleaned = fold_percent_spaces(&normalize_text(&strip_inline_code(&raw_un_fenced)));
        if cleaned.trim().is_empty() {
            prev_cleaned.clear();
            prev_lineno = 0;
            continue;
        }
        // Catch `100\n%` split across consecutive non-fenced lines without widening `2100%`.
        if prev_lineno > 0 && cleaned.trim_start().starts_with('%') {
            let tail = prev_cleaned.trim_end();
            if let Some(prefix) = tail.strip_suffix("100") {
                let before = prefix.chars().next_back();
                if !before.is_some_and(|c| c.is_ascii_digit()) {
                    hits.push(format_finding(path, prev_lineno, "absolute", "100%"));
                }
            }
        }
        if !prev_cleaned.is_empty()
            && prev_cleaned.replace("||", "").contains('|')
            && is_table_delim_row(&cleaned)
        {
            hits.push(format_finding(path, lineno, "markdown_table", "pipe table"));
        }
        let no_url = strip_urls(&cleaned);
        let no_url_chars: Vec<char> = no_url.chars().collect();
        for &(category, terms) in RULES {
            for &term in terms {
                if term_matches(&no_url, &no_url_chars, term) {
                    hits.push(format_finding(path, lineno, category, term));
                }
            }
        }
        for label in find_ai_template_pairs(&no_url) {
            hits.push(format_finding(path, lineno, "ai_cliche", label));
        }
        for cue in find_patronizing_parentheticals(&no_url) {
            hits.push(format_finding(
                path,
                lineno,
                "ai_cliche",
                &format!("patronizing_parenthetical({cue})"),
            ));
        }
        let sc_hits = find_sc_only_chars(&no_url);
        if !sc_hits.is_empty() {
            hits.push(format_finding(path, lineno, "simplified_chinese", &sc_hits));
        }
        prev_cleaned = cleaned;
        prev_lineno = lineno;
    }
    hits
}

/// Returns violations formatted as `path:line:category:term | fix=<hint>`.
pub fn lint_text(text: &str, path: &str) -> Vec<String> {
    let banned = load_banned_terms();
    lint_text_with_banned(text, path, &banned)
}

/// Runs linter on `paths` (`"-"` or empty = stdin). Returns 0 clean, 1 hits, 2 I/O or config error.
pub fn run_files(paths: &[String], quiet: bool) -> i32 {
    let targets: Vec<&str> = if paths.is_empty() {
        vec!["-"]
    } else {
        paths.iter().map(String::as_str).collect()
    };
    let banned = match load_banned_terms_checked() {
        Ok(b) => b,
        Err(err) => {
            eprintln!("reply-lint: {err}");
            return 2;
        }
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
        hits.extend(lint_text_with_banned(&text, path, &banned));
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
    if !lint_text_with_banned(clean, "clean.md", &[]).is_empty() {
        eprintln!("FAIL: clean sample flagged");
        return 1;
    }
    if !lint_text_with_banned(quoted, "quoted.md", &[]).is_empty() {
        eprintln!("FAIL: quoted sample flagged");
        return 1;
    }
    if !lint_text_with_banned("a || b\n--- | ---\n", "or.md", &[]).is_empty() {
        eprintln!("FAIL: logical OR false positive");
        return 1;
    }
    if !lint_text_with_banned("`| a | b |`\n| --- | --- |\n", "inline_tbl.md", &[]).is_empty() {
        eprintln!("FAIL: inline code table false positive");
        return 1;
    }
    let got_bad = lint_text_with_banned(bad, "bad.md", &[]);
    if got_bad != expected_bad {
        eprintln!("FAIL: mismatch got={got_bad:?} exp={expected_bad:?}");
        return 1;
    }

    let extra = concat!(
        "You\u{2019}re absolutely right. Let me know if you need anything. ",
        "說得太對 絕殺 零副作用 永不 徹底 去睡 記得休息 先去休息 ",
        "要順手打成 哪邊怪怪的 要不要我幫你 跟我說一聲我就 ",
        "Want me to push? Should I go ahead? Let me know if I should. ",
        "溫馨提醒 貼心提醒\n",
    );
    let extra_hits = lint_text_with_banned(extra, "extra.md", &[]);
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

    let ai_clean = concat!(
        "預設模型已鎖定（預設 Gemini Neon (XHigh)），測試全過（58/58 PASS）。\n",
        "這不是網路問題。無論如何先停掉。\n",
        "這不是主要問題。後面而是另一件事。\n",
        "這沒關係，先看 log；規則禁用 `不是…而是…`。\n",
    );
    if !lint_text_with_banned(ai_clean, "ai_clean.md", &[]).is_empty() {
        eprintln!("FAIL: ai_cliche clean sample flagged");
        return 1;
    }
    let ai_bad = concat!(
        "具備將複雜需求轉化為穩定系統\n",
        "這不是功能問題，而是架構債\n",
        "無論白天或深夜皆穩定運行\n",
        "設定好了（別擔心，這很正常）\n",
        "已處理 (白話來說就是重啟)\n",
    );
    let expected_ai_bad = vec![
        format_finding("ai_bad.md", 1, "ai_cliche", "具備將…轉化為…"),
        format_finding("ai_bad.md", 2, "ai_cliche", "不是…而是…"),
        format_finding("ai_bad.md", 3, "ai_cliche", "無論…皆…"),
        format_finding("ai_bad.md", 4, "ai_cliche", "patronizing_parenthetical(別擔心)"),
        format_finding("ai_bad.md", 4, "ai_cliche", "patronizing_parenthetical(這很正常)"),
        format_finding("ai_bad.md", 5, "ai_cliche", "patronizing_parenthetical(白話來說)"),
    ];
    let got_ai_bad = lint_text_with_banned(ai_bad, "ai_bad.md", &[]);
    if got_ai_bad != expected_ai_bad {
        eprintln!("FAIL: ai_cliche mismatch got={got_ai_bad:?} exp={expected_ai_bad:?}");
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
        "SELFTEST_OK positive=5 negative={} cli_files=2",
        got_bad.len() + extra_hits.len() + got_ai_bad.len()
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
            "ai_cliche",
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

    #[test]
    fn banned_terms_config_pos_neg_missing_mutation_and_validation() {
        let dir = std::env::temp_dir().join(format!("reply-lint-banned-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("banned-terms.json");

        // 1. Missing file skips cleanly.
        let missing = load_banned_terms_from(&dir.join("absent.json"));
        assert!(missing.is_empty());
        assert!(lint_text_with_banned("avoid old_label here\n", "t.md", &missing).is_empty());

        // 2. Valid config flags banned term with replacement hint, allows clean/quoted text.
        fs::write(
            &cfg,
            r#"[
  {"term": "old_label", "replacement": "new_label", "rule": "owner_term"},
  {"term": "\u820a\u8a5e", "replacement": "\u65b0\u8a5e"}
]"#,
        )
        .unwrap();
        let loaded = load_banned_terms_from(&cfg);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].rule, "owner_term");
        assert_eq!(loaded[1].term, "舊詞");
        assert_eq!(loaded[1].replacement, "新詞");
        assert_eq!(loaded[1].rule, "banned_term");

        let hits = lint_text_with_banned("Use old_label and 舊詞.\n", "b.md", &loaded);
        assert_eq!(
            hits,
            vec![
                "b.md:1:owner_term:old_label | fix=replace with 'new_label'".to_string(),
                "b.md:1:banned_term:舊詞 | fix=replace with '新詞'".to_string(),
            ]
        );
        // Allowed text passes cleanly; neither inline backticks nor fenced blocks bypass banned-terms.
        assert!(
            lint_text_with_banned("Use new_label and 新詞.\n", "ok.md", &loaded).is_empty()
        );
        assert_eq!(
            lint_text_with_banned("Do not wrap `old_label`.\n", "bt.md", &loaded),
            vec!["bt.md:1:owner_term:old_label | fix=replace with 'new_label'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("```\n舊詞\n```\n", "fence.md", &loaded),
            vec!["fence.md:2:banned_term:舊詞 | fix=replace with '新詞'".to_string()]
        );

        // 3. Mutation: removing entry flips deny -> allow.
        fs::write(&cfg, "[]").unwrap();
        let empty = load_banned_terms_from(&cfg);
        assert!(empty.is_empty());
        assert!(lint_text_with_banned("Use old_label and 舊詞.\n", "m.md", &empty).is_empty());

        // 4. Strict validation rejects malformed configs.
        for bad in [
            "{}",
            "[{\"replacement\":\"x\"}]",
            "[{\"term\":\"\"}]",
            "[{\"term\":\"x\",\"unknown\":1}]",
            "[{\"term\":\"x\"}] trailing",
        ] {
            assert!(
                parse_banned_terms_json(bad).is_err(),
                "expected error for malformed config: {bad}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn banned_terms_optional_reason_emitted_and_unknown_rejected() {
        let with_reason = parse_banned_terms_json(
            r#"[
  {"term": "legacy_term", "replacement": "modern_term", "rule": "style_term", "reason": "Directive 2026-01: keep naming consistent"},
  {"term": "drop_only", "reason": "Obsolete internal alias"},
  {"term": "plain_term", "replacement": "clean_term", "reason": "   "}
]"#,
        )
        .unwrap();
        assert_eq!(with_reason.len(), 3);
        assert_eq!(
            lint_text_with_banned("Avoid legacy_term.\n", "r.md", &with_reason),
            vec![
                "r.md:1:style_term:legacy_term | fix=replace with 'modern_term' | reason=Directive 2026-01: keep naming consistent".to_string()
            ]
        );
        assert_eq!(
            lint_text_with_banned("Avoid drop_only.\n", "r.md", &with_reason),
            vec![
                "r.md:1:banned_term:drop_only | fix=remove banned term | reason=Obsolete internal alias".to_string()
            ]
        );
        assert_eq!(
            lint_text_with_banned("Avoid plain_term.\n", "r.md", &with_reason),
            vec!["r.md:1:banned_term:plain_term | fix=replace with 'clean_term'".to_string()]
        );

        // Mutation: removing optional reason yields clean fix= output with no reason suffix.
        let mut without_reason = with_reason.clone();
        without_reason[0].reason.clear();
        assert_eq!(
            lint_text_with_banned("Avoid legacy_term.\n", "r.md", &without_reason),
            vec!["r.md:1:style_term:legacy_term | fix=replace with 'modern_term'".to_string()]
        );

        // Unknown field must still fail closed.
        assert!(
            parse_banned_terms_json(r#"[{"term":"x","extra_field":"y"}]"#).is_err(),
            "unknown field should still be rejected"
        );
    }

    #[test]
    fn normalizes_unicode_cf_fullwidth_and_cjk_spaces() {
        let banned = parse_banned_terms_json(
            r#"[{"term":"禁止詞組","replacement":"允許詞","rule":"owner_term"}]"#,
        )
        .unwrap();
        assert_eq!(
            lint_text_with_banned("進度１００％完成。\n", "fw.md", &banned),
            vec![format_finding("fw.md", 1, "absolute", "100%")]
        );
        assert_eq!(
            lint_text_with_banned("進度 100 % 完成。\n", "sp.md", &banned),
            vec![format_finding("sp.md", 1, "absolute", "100%")]
        );
        assert_eq!(
            lint_text_with_banned("10\u{200b}0% done.\n", "zw.md", &banned),
            vec![format_finding("zw.md", 1, "absolute", "100%")]
        );
        assert_eq!(
            lint_text_with_banned("這是禁止 詞組。\n", "cjk.md", &banned),
            vec!["cjk.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("這是禁止\u{200b}詞組。\n", "cjk_zw.md", &banned),
            vec!["cjk_zw.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("不要寫 `禁止詞組`。\n", "cjk_bt.md", &banned),
            vec!["cjk_bt.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        // Clean spaced CJK / numbers still pass.
        assert!(lint_text_with_banned("進度 95 % 驗證中。\n", "ok.md", &banned).is_empty());

        // Malformed banned-terms file returns Err in checked loader.
        let dir = std::env::temp_dir().join(format!("reply-lint-checked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.json");
        fs::write(&bad, "{broken").unwrap();
        assert!(load_banned_terms_from_checked(&bad).is_err());
        assert!(load_banned_terms_from_checked(&dir.join("absent.json")).unwrap().is_empty());
        // Required (explicit) loader must fail closed on missing, directory, and empty files.
        assert!(load_banned_terms_from_required(&dir.join("absent.json")).is_err());
        assert!(load_banned_terms_from_required(&dir).is_err());
        let empty = dir.join("empty.json");
        fs::write(&empty, "   \n").unwrap();
        assert!(load_banned_terms_from_required(&empty).is_err());
        assert!(load_banned_terms_from_checked(&empty).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round2_evasion_whitespace_combining_kangxi_fenced_and_crossline() {
        let banned = parse_banned_terms_json(
            r#"[
  {"term":"禁止詞組","replacement":"允許詞","rule":"owner_term"},
  {"term":"人肉","replacement":"自動化","rule":"owner_term"}
]"#,
        )
        .unwrap();
        // Whitespace evasion before % (NBSP, ideographic space, newline).
        for sample in ["進度 100\u{00a0}% 完成。\n", "進度 100\u{3000}% 完成。\n", "進度 100\n% 完成。\n"] {
            assert_eq!(
                lint_text_with_banned(sample, "ws.md", &banned),
                vec![format_finding("ws.md", 1, "absolute", "100%")],
                "failed for {sample:?}"
            );
        }
        // Combining marks, variation selector, Hangul filler, Braille blank, soft hyphen, Kangxi radical.
        assert_eq!(
            lint_text_with_banned("禁\u{0301}止\u{fe0f}詞\u{3164}組\n", "cm.md", &banned),
            vec!["cm.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("禁\u{2800}止\u{00ad}詞組\n", "br.md", &banned),
            vec!["br.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("不要\u{2f08}肉處理。\n", "kx.md", &banned),
            vec!["kx.md:1:owner_term:人肉 | fix=replace with '自動化'".to_string()]
        );
        // Fenced block, cross-line split, and inline markdown bold split.
        assert_eq!(
            lint_text_with_banned("```\n禁止詞組\n```\n", "fn.md", &banned),
            vec!["fn.md:2:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("禁止\n詞組\n", "nl.md", &banned),
            vec!["nl.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        assert_eq!(
            lint_text_with_banned("禁止**詞組**\n", "md.md", &banned),
            vec!["md.md:1:owner_term:禁止詞組 | fix=replace with '允許詞'".to_string()]
        );
        // Positive: `2100\n%` must not trigger `100%`.
        assert!(lint_text_with_banned("up to 2100\n% peak\n", "ok.md", &banned).is_empty());
    }

    #[test]
    fn ai_cliche_helpers_respect_boundaries_and_utf8_safety() {
        assert_eq!(find_ai_template_pairs("這不是問題，而是設定"), vec!["不是…而是…"]);
        assert!(find_ai_template_pairs("這不是問題。後面而是設定").is_empty());
        assert_eq!(
            extract_parenthetical_spans("預設（Gemini (XHigh)）"),
            vec!["XHigh", "Gemini (XHigh)"]
        );
        assert!(extract_parenthetical_spans("（未閉合").is_empty());
        assert_eq!(
            find_patronizing_parentheticals("好了（別 擔 心）"),
            vec!["別擔心"]
        );
        assert!(find_patronizing_parentheticals("這沒關係，先修").is_empty());
        assert_eq!(
            find_patronizing_parentheticals("好了（詳見 a) 別擔心）"),
            vec!["別擔心"]
        );
        assert_eq!(
            strip_urls("見「https://example.com」溫馨提醒"),
            "見「 」溫馨提醒"
        );
        assert_eq!(
            strip_urls("參考 file:///tmp/溫馨提醒.md，貼心提醒"),
            "參考  ，貼心提醒"
        );
    }
}
