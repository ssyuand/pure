//! Zero-dependency, linear-time, ReDoS-proof Thompson NFA / PikeVM regular expression engine.
//!
//! Guarantees `O(text_chars * nfa_states)` worst-case matching time with zero exponential
//! backtracking, generation-stamped epsilon-cycle protection, interned and compacted
//! character classes (O(1) ASCII bitmap + coalesced sorted non-ASCII ranges), and compile-time
//! bounds on pattern size, nesting depth, quantifier expansion, and NFA state count.
//!
//! ## Intentional Semantics vs Python 3 `re`
//! - Non-multiline `$`, `\Z`, and `\z` are all strict end-of-text (`EndText`) and never match
//!   before a trailing `\n`.
//! - `\d` matches ASCII digits `0-9` (`char::is_ascii_digit`); `\s` matches Rust
//!   `char::is_whitespace()`; `\w` matches `char::is_alphanumeric() || c == '_'`.
//! - Empty-match repetitions such as `(?:|a)*` follow Thompson NFA / PikeVM semantics
//!   (matching Go `regexp` and Rust `regex`).
//! - `find_iter` advances by one UTF-8 scalar value after zero-width matches while preserving
//!   full-string anchor and word-boundary context.
//! - Inline flag directives (`(?i)`, `(?-i)`, `(?m)`, `(?s)`, `(?im-s)`) are scoped to their
//!   enclosing group across subsequent `|` alternatives (matching Rust `regex`).

use std::cmp::Ordering;
use std::fmt;
use std::ops::Range;

/// Maximum allowed pattern length in UTF-8 bytes.
pub const MAX_PATTERN_BYTES: usize = 4096;
/// Maximum allowed parenthesized group nesting depth.
pub const MAX_NESTING_DEPTH: usize = 64;
/// Maximum allowed repetition count in `{m}`, `{m,}`, `{,n}`, or `{m,n}`.
pub const MAX_REPEAT_COUNT: usize = 1024;
/// Maximum allowed NFA states in a compiled regex.
pub const MAX_NFA_STATES: usize = 8192;

/// Upper bound on AST->NFA compilation steps to prevent zero-state expansion bombs
/// such as deeply nested empty repetitions `((?:){50}){50}`.
const MAX_COMPILE_STEPS: usize = MAX_NFA_STATES * 4;

/// Non-ASCII characters whose simple two-hop case-fold closure maps to ASCII or to another
/// non-ASCII letter whose own two-hop fold does not map back to them. Checked at compile time
/// when folding non-ASCII ranges inside `(?i)` character classes.
const ASYMMETRIC_CASE_FOLD_CHARS: &[char] = &[
    '\u{00b5}', // µ -> μ / Μ
    '\u{0131}', // ı -> I / i
    '\u{017f}', // ſ -> S / s
    '\u{01c5}', // ǅ -> ǆ / Ǆ
    '\u{01c8}', // ǈ -> ǉ / Ǉ
    '\u{01cb}', // ǋ -> ǌ / Ǌ
    '\u{01f2}', // ǲ -> ǳ / Ǳ
    '\u{0345}', // ͅ -> Ι / ι
    '\u{03c2}', // ς -> Σ / σ
    '\u{03d0}', // ϐ -> Β / β
    '\u{03d1}', // ϑ -> Θ / θ
    '\u{03d5}', // ϕ -> Φ / φ
    '\u{03d6}', // ϖ -> Π / π
    '\u{03f0}', // ϰ -> Κ / κ
    '\u{03f1}', // ϱ -> Ρ / ρ
    '\u{03f4}', // ϴ -> θ / Θ
    '\u{03f5}', // ϵ -> Ε / ε
    '\u{1c80}', // ᲀ -> В / в
    '\u{1c81}', // ᲁ -> Д / д
    '\u{1c82}', // ᲂ -> О / о
    '\u{1c83}', // ᲃ -> С / с
    '\u{1c84}', // ᲄ -> Т / т
    '\u{1c85}', // ᲅ -> Т / т
    '\u{1c86}', // ᲆ -> Ъ / ъ
    '\u{1c87}', // ᲇ -> Ѣ / ѣ
    '\u{1c88}', // ᲈ -> Ꙋ / ꙋ
    '\u{1e9b}', // ẛ -> Ṡ / ṡ
    '\u{1e9e}', // ẞ -> ß
    '\u{1f88}', // ᾈ -> ᾀ
    '\u{1f89}', // ᾉ -> ᾁ
    '\u{1f8a}', // ᾊ -> ᾂ
    '\u{1f8b}', // ᾋ -> ᾃ
    '\u{1f8c}', // ᾌ -> ᾄ
    '\u{1f8d}', // ᾍ -> ᾅ
    '\u{1f8e}', // ᾎ -> ᾆ
    '\u{1f8f}', // ᾏ -> ᾇ
    '\u{1f98}', // ᾘ -> ᾐ
    '\u{1f99}', // ᾙ -> ᾑ
    '\u{1f9a}', // ᾚ -> ᾒ
    '\u{1f9b}', // ᾛ -> ᾓ
    '\u{1f9c}', // ᾜ -> ᾔ
    '\u{1f9d}', // ᾝ -> ᾕ
    '\u{1f9e}', // ᾞ -> ᾖ
    '\u{1f9f}', // ᾟ -> ᾗ
    '\u{1fa8}', // ᾨ -> ᾠ
    '\u{1fa9}', // ᾩ -> ᾡ
    '\u{1faa}', // ᾪ -> ᾢ
    '\u{1fab}', // ᾫ -> ᾣ
    '\u{1fac}', // ᾬ -> ᾤ
    '\u{1fad}', // ᾭ -> ᾥ
    '\u{1fae}', // ᾮ -> ᾦ
    '\u{1faf}', // ᾯ -> ᾧ
    '\u{1fbc}', // ᾼ -> ᾳ
    '\u{1fbe}', // ι -> Ι / ι
    '\u{1fcc}', // ῌ -> ῃ
    '\u{1ffc}', // ῼ -> ῳ
    '\u{2126}', // Ω -> ω / Ω
    '\u{212a}', // K -> k / K
    '\u{212b}', // Å -> å / Å
];

/// Error returned when compiling an invalid, unsupported, or resource-exceeding regex pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexError {
    pub message: String,
    pub offset: Option<usize>,
}

impl RegexError {
    fn new(message: impl Into<String>, offset: Option<usize>) -> Self {
        Self {
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            Some(off) => write!(f, "{} (at byte {})", self.message, off),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for RegexError {}

/// A match span represented as UTF-8 byte offsets `[start, end)` into the searched `&str`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub end: usize,
}

impl Match {
    /// Returns the matched substring slice from `text`.
    pub fn as_str<'t>(&self, text: &'t str) -> &'t str {
        &text[self.start..self.end]
    }

    /// Returns the byte length of the match.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Returns `true` if the match has zero byte length.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Returns the byte offset range `self.start..self.end`.
    pub fn range(&self) -> Range<usize> {
        self.start..self.end
    }
}

/// A compiled linear-time regular expression backed by a Thompson NFA / PikeVM.
#[derive(Debug, Clone)]
pub struct Regex {
    pattern: String,
    states: Vec<State>,
    classes: Vec<CharClass>,
    start: usize,
}

impl Regex {
    /// Compiles `pattern` into a linear-time Thompson NFA.
    ///
    /// Fails closed with `Err(RegexError)` on syntax errors, unsupported constructs
    /// (backreferences, octal escapes, lookarounds, atomic/possessive quantifiers, unknown
    /// escapes or `(?...)` extensions), or resource limit violations.
    pub fn new(pattern: &str) -> Result<Self, RegexError> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(RegexError::new(
                format!(
                    "pattern length {} exceeds maximum {} bytes",
                    pattern.len(),
                    MAX_PATTERN_BYTES
                ),
                None,
            ));
        }
        let mut parser = Parser::new(pattern);
        let ast = parser.parse()?;
        let classes = parser.classes;
        let mut compiler = Compiler::new();
        let match_state = compiler.emit(State::Match)?;
        let start = compiler.compile_node(&ast, match_state)?;
        Ok(Self {
            pattern: pattern.to_owned(),
            states: compiler.states,
            classes,
            start,
        })
    }

    /// Returns `true` if and only if there is a match for this regex anywhere in `text`.
    pub fn is_match(&self, text: &str) -> bool {
        self.run_vm(text, 0, true).is_some()
    }

    /// Returns the leftmost-first match in `text`, obeying greedy vs lazy quantifier precedence.
    pub fn find(&self, text: &str) -> Option<Match> {
        self.run_vm(text, 0, false)
    }

    /// Returns an iterator over all non-overlapping leftmost-first matches in `text`.
    ///
    /// Zero-width matches advance cleanly by one UTF-8 scalar value so iteration always
    /// terminates and never splits a multibyte character.
    pub fn find_iter<'r, 't>(&'r self, text: &'t str) -> FindIter<'r, 't> {
        FindIter {
            regex: self,
            text,
            pos: 0,
            done: false,
        }
    }

    /// Returns the original pattern string used to compile this regex.
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Escapes all regex metacharacters in `literal` so the returned pattern matches
    /// `literal` verbatim (matching Python `re.escape` semantics for pattern building).
    pub fn escape(literal: &str) -> String {
        let mut out = String::with_capacity(literal.len());
        for ch in literal.chars() {
            if is_regex_meta(ch) {
                out.push('\\');
            }
            out.push(ch);
        }
        out
    }

    fn find_at(&self, text: &str, at: usize) -> Option<Match> {
        if at > text.len() || !text.is_char_boundary(at) {
            return None;
        }
        self.run_vm(text, at, false)
    }
}

/// Iterator over all non-overlapping matches of a [`Regex`] in a `&str`.
#[derive(Debug, Clone)]
pub struct FindIter<'r, 't> {
    regex: &'r Regex,
    text: &'t str,
    pos: usize,
    done: bool,
}

impl Iterator for FindIter<'_, '_> {
    type Item = Match;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let Some(m) = self.regex.find_at(self.text, self.pos) else {
            self.done = true;
            return None;
        };
        if m.start == m.end {
            if m.end >= self.text.len() {
                self.done = true;
            } else {
                let ch_len = self.text[m.end..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                self.pos = m.end + ch_len;
            }
        } else {
            self.pos = m.end;
        }
        Some(m)
    }
}

impl std::iter::FusedIterator for FindIter<'_, '_> {}

fn is_regex_meta(ch: char) -> bool {
    matches!(
        ch,
        '\\' | '.'
            | '+'
            | '*'
            | '?'
            | '('
            | ')'
            | '|'
            | '['
            | ']'
            | '{'
            | '}'
            | '^'
            | '$'
            | '#'
            | '&'
            | '-'
            | '~'
    )
}

// ============================================================================
// AST & Compacted Interned Character Classes
// ============================================================================

#[derive(Debug, Clone, Copy, Default)]
struct Flags {
    case_insensitive: bool,
    multi_line: bool,
    dot_all: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shorthand {
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl Shorthand {
    fn matches(self, ch: char) -> bool {
        match self {
            Self::Digit => ch.is_ascii_digit(),
            Self::NotDigit => !ch.is_ascii_digit(),
            Self::Word => is_word_char(ch),
            Self::NotWord => !is_word_char(ch),
            Self::Space => ch.is_whitespace(),
            Self::NotSpace => !ch.is_whitespace(),
        }
    }
}

const SHORTHAND_NOT_DIGIT: u8 = 1 << 0;
const SHORTHAND_WORD: u8 = 1 << 1;
const SHORTHAND_NOT_WORD: u8 = 1 << 2;
const SHORTHAND_SPACE: u8 = 1 << 3;
const SHORTHAND_NOT_SPACE: u8 = 1 << 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssertKind {
    StartText,
    StartLine,
    EndText,
    EndLine,
    WordBoundary,
    NonWordBoundary,
}

/// Compacted character class stored once in `Regex.classes` and referenced by `class_id`.
///
/// - `ascii_bits`: 128-bit bitmap covering all ASCII chars `0..=127` (with ASCII chars,
///   ASCII ranges, ASCII portions of shorthands, ASCII case folding, and ASCII-folding
///   non-ASCII chars like `K`/`ſ`/`ı` pre-folded at compile time).
/// - `non_ascii_shorthands`: deduplicated bitmask of shorthand classes that can match non-ASCII.
/// - `non_ascii_ranges`: sorted, coalesced disjoint ranges `(lo, hi)` with `lo >= '\u{80}'`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CharClass {
    ascii_bits: [u64; 2],
    non_ascii_shorthands: u8,
    non_ascii_ranges: Vec<(char, char)>,
    negated: bool,
    case_insensitive: bool,
}

impl CharClass {
    #[inline]
    fn ascii_contains(&self, b: u8) -> bool {
        let word = (b >> 6) as usize;
        let bit = b & 63;
        ((self.ascii_bits[word] >> bit) & 1) != 0
    }

    fn matches_non_ascii_shorthands(&self, ch: char) -> bool {
        let mask = self.non_ascii_shorthands;
        if mask == 0 {
            return false;
        }
        if (mask & SHORTHAND_NOT_DIGIT) != 0 {
            // Every non-ASCII char is not an ASCII digit.
            return true;
        }
        if (mask & SHORTHAND_WORD) != 0 && is_word_char(ch) {
            return true;
        }
        if (mask & SHORTHAND_NOT_WORD) != 0 && !is_word_char(ch) {
            return true;
        }
        if (mask & SHORTHAND_SPACE) != 0 && ch.is_whitespace() {
            return true;
        }
        if (mask & SHORTHAND_NOT_SPACE) != 0 && !ch.is_whitespace() {
            return true;
        }
        false
    }

    fn matches(&self, ch: char) -> bool {
        let hit = if ch.is_ascii() {
            // All ASCII matches (including ASCII case folds, ASCII shorthands, and non-ASCII
            // chars/ranges folding into ASCII under `(?i)`) are pre-folded into `ascii_bits`.
            self.ascii_contains(ch as u8)
        } else if self.matches_non_ascii_shorthands(ch) {
            true
        } else if !self.case_insensitive {
            ranges_contain(&self.non_ascii_ranges, ch)
        } else {
            let mut found = false;
            for variant in case_fold_variants(ch).into_iter().flatten() {
                if variant.is_ascii() {
                    if self.ascii_contains(variant as u8) {
                        found = true;
                        break;
                    }
                } else if ranges_contain(&self.non_ascii_ranges, variant) {
                    found = true;
                    break;
                }
            }
            found
        };
        if self.negated { !hit } else { hit }
    }
}

struct CharClassBuilder {
    ascii_bits: [u64; 2],
    non_ascii_shorthands: u8,
    non_ascii_ranges: Vec<(char, char)>,
    negated: bool,
    case_insensitive: bool,
}

impl CharClassBuilder {
    fn new(negated: bool, case_insensitive: bool) -> Self {
        Self {
            ascii_bits: [0; 2],
            non_ascii_shorthands: 0,
            non_ascii_ranges: Vec::new(),
            negated,
            case_insensitive,
        }
    }

    fn set_ascii(&mut self, b: u8) {
        let word = (b >> 6) as usize;
        let bit = b & 63;
        self.ascii_bits[word] |= 1u64 << bit;
    }

    fn add_single_exact(&mut self, ch: char) {
        if ch.is_ascii() {
            self.set_ascii(ch as u8);
        } else {
            self.non_ascii_ranges.push((ch, ch));
        }
    }

    fn add_char(&mut self, ch: char) {
        if self.case_insensitive {
            for variant in case_fold_variants(ch).into_iter().flatten() {
                self.add_single_exact(variant);
            }
        } else {
            self.add_single_exact(ch);
        }
    }

    fn add_range(&mut self, lo: char, hi: char) {
        if lo <= '\x7f' {
            let a_lo = lo as u8;
            let a_hi = (hi as u32).min(127) as u8;
            for b in a_lo..=a_hi {
                self.set_ascii(b);
                if self.case_insensitive {
                    self.set_ascii(b.to_ascii_lowercase());
                    self.set_ascii(b.to_ascii_uppercase());
                }
            }
        }
        if hi > '\x7f' {
            let n_lo = if lo <= '\x7f' { '\u{80}' } else { lo };
            self.non_ascii_ranges.push((n_lo, hi));
            if self.case_insensitive {
                for &special in ASYMMETRIC_CASE_FOLD_CHARS {
                    if n_lo <= special && special <= hi {
                        for variant in case_fold_variants(special).into_iter().flatten() {
                            self.add_single_exact(variant);
                        }
                    }
                }
            }
        }
    }

    fn add_shorthand(&mut self, kind: Shorthand) {
        for b in 0u8..=127u8 {
            if kind.matches(char::from(b)) {
                self.set_ascii(b);
            }
        }
        match kind {
            Shorthand::Digit => {}
            Shorthand::NotDigit => self.non_ascii_shorthands |= SHORTHAND_NOT_DIGIT,
            Shorthand::Word => self.non_ascii_shorthands |= SHORTHAND_WORD,
            Shorthand::NotWord => self.non_ascii_shorthands |= SHORTHAND_NOT_WORD,
            Shorthand::Space => self.non_ascii_shorthands |= SHORTHAND_SPACE,
            Shorthand::NotSpace => self.non_ascii_shorthands |= SHORTHAND_NOT_SPACE,
        }
    }

    fn build(mut self) -> CharClass {
        self.non_ascii_ranges
            .sort_unstable_by_key(|&(lo, hi)| (lo, hi));
        let mut merged: Vec<(char, char)> = Vec::with_capacity(self.non_ascii_ranges.len());
        for (lo, hi) in self.non_ascii_ranges {
            if let Some(last) = merged.last_mut()
                && (lo as u32) <= (last.1 as u32).saturating_add(1)
            {
                if hi > last.1 {
                    last.1 = hi;
                }
            } else {
                merged.push((lo, hi));
            }
        }
        CharClass {
            ascii_bits: self.ascii_bits,
            non_ascii_shorthands: self.non_ascii_shorthands,
            non_ascii_ranges: merged,
            negated: self.negated,
            case_insensitive: self.case_insensitive,
        }
    }
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Literal {
        ch: char,
        case_insensitive: bool,
    },
    Any {
        dot_all: bool,
    },
    Shorthand(Shorthand),
    Class(usize),
    Assert(AssertKind),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        node: Box<Ast>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
}

// ============================================================================
// Recursive-Descent Parser
// ============================================================================

enum ParseItem {
    Atom(Ast),
    Anchor(AssertKind),
    FlagDirective,
}

enum ClassAtom {
    Char(char),
    Shorthand(Shorthand),
}

struct BraceQuant {
    min: usize,
    max: Option<usize>,
    end_pos: usize,
}

struct Parser<'a> {
    pattern: &'a str,
    bytes: &'a [u8],
    pos: usize,
    flags: Flags,
    classes: Vec<CharClass>,
}

impl<'a> Parser<'a> {
    fn new(pattern: &'a str) -> Self {
        Self {
            pattern,
            bytes: pattern.as_bytes(),
            pos: 0,
            flags: Flags::default(),
            classes: Vec::new(),
        }
    }

    fn parse(&mut self) -> Result<Ast, RegexError> {
        let ast = self.parse_alt(0)?;
        if self.pos != self.bytes.len() {
            return Err(RegexError::new(
                "unmatched closing parenthesis ')'",
                Some(self.pos),
            ));
        }
        Ok(ast)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_char(&self) -> Option<char> {
        self.pattern[self.pos..].chars().next()
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Ast, RegexError> {
        let mut branches = Vec::new();
        branches.push(self.parse_concat(depth)?);
        while self.peek_byte() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_concat(depth)?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Ast::Empty))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self, depth: usize) -> Result<Ast, RegexError> {
        let mut items = Vec::new();
        while let Some(b) = self.peek_byte() {
            if b == b'|' || b == b')' {
                break;
            }
            if matches!(b, b'*' | b'+' | b'?') {
                return Err(RegexError::new("nothing to repeat", Some(self.pos)));
            }
            if b == b'{' {
                match self.try_scan_brace_quantifier() {
                    Some(Err(err)) => return Err(err),
                    Some(Ok(_)) => {
                        return Err(RegexError::new("nothing to repeat", Some(self.pos)));
                    }
                    None => {}
                }
            }

            let parsed = self.parse_item(depth)?;
            match parsed {
                ParseItem::FlagDirective => {
                    self.reject_following_quantifier("inline flag directive cannot be quantified")?;
                }
                ParseItem::Anchor(kind) => {
                    self.reject_following_quantifier("anchor cannot be quantified")?;
                    items.push(Ast::Assert(kind));
                }
                ParseItem::Atom(atom) => {
                    let node = self.parse_optional_quantifier(atom)?;
                    items.push(node);
                }
            }
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap_or(Ast::Empty)),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn reject_following_quantifier(&self, msg: &str) -> Result<(), RegexError> {
        match self.peek_byte() {
            Some(b'*' | b'+' | b'?') => Err(RegexError::new(msg, Some(self.pos))),
            Some(b'{') => match self.try_scan_brace_quantifier() {
                Some(Err(err)) => Err(err),
                Some(Ok(_)) => Err(RegexError::new(msg, Some(self.pos))),
                None => Ok(()),
            },
            _ => Ok(()),
        }
    }

    fn parse_optional_quantifier(&mut self, atom: Ast) -> Result<Ast, RegexError> {
        let quant = match self.peek_byte() {
            Some(b'*') => {
                self.pos += 1;
                Some((0usize, None))
            }
            Some(b'+') => {
                self.pos += 1;
                Some((1usize, None))
            }
            Some(b'?') => {
                self.pos += 1;
                Some((0usize, Some(1usize)))
            }
            Some(b'{') => match self.try_scan_brace_quantifier() {
                Some(Err(err)) => return Err(err),
                Some(Ok(q)) => {
                    self.pos = q.end_pos;
                    Some((q.min, q.max))
                }
                None => None,
            },
            _ => None,
        };

        let Some((min, max)) = quant else {
            return Ok(atom);
        };

        let lazy = if self.peek_byte() == Some(b'?') {
            self.pos += 1;
            true
        } else {
            false
        };

        // Fail closed on stacked or possessive quantifiers (`a**`, `a++`, `a?+`, `a*+`, `a{2}{3}`, `a??+`).
        self.reject_following_quantifier("multiple or possessive quantifiers are not supported")?;

        Ok(Ast::Repeat {
            node: Box::new(atom),
            min,
            max,
            lazy,
        })
    }

    /// Attempts to scan a brace quantifier matching `{\d+}` or `{\d*,\d*}` starting at `self.pos`
    /// (matching Python 3 `re`: `{m}`, `{m,}`, `{m,n}`, `{,n}`, `{,}` are quantifiers; `{}` is literal).
    ///
    /// Returns:
    /// - `None` if the syntax does not match a brace quantifier (treat `{` as a literal).
    /// - `Some(Err(..))` if it matches the quantifier shape but violates bounds (`min > max` or `> MAX_REPEAT_COUNT`).
    /// - `Some(Ok(BraceQuant))` for a valid quantifier.
    fn try_scan_brace_quantifier(&self) -> Option<Result<BraceQuant, RegexError>> {
        let start = self.pos;
        if self.bytes.get(start) != Some(&b'{') {
            return None;
        }
        let mut p = start + 1;
        let d1_start = p;
        while matches!(self.bytes.get(p), Some(b'0'..=b'9')) {
            p += 1;
        }
        let d1_end = p;

        match self.bytes.get(p) {
            Some(b'}') => {
                // `{}` with neither digits nor comma is literal `{}` in Python 3 `re`.
                if d1_start == d1_end {
                    return None;
                }
                let min = match parse_bounded_repeat(&self.pattern[d1_start..d1_end], start) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                Some(Ok(BraceQuant {
                    min,
                    max: Some(min),
                    end_pos: p + 1,
                }))
            }
            Some(b',') => {
                p += 1;
                let d2_start = p;
                while matches!(self.bytes.get(p), Some(b'0'..=b'9')) {
                    p += 1;
                }
                let d2_end = p;
                if self.bytes.get(p) != Some(&b'}') {
                    return None;
                }
                let min = if d1_start == d1_end {
                    0
                } else {
                    match parse_bounded_repeat(&self.pattern[d1_start..d1_end], start) {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    }
                };
                if d2_start == d2_end {
                    Some(Ok(BraceQuant {
                        min,
                        max: None,
                        end_pos: p + 1,
                    }))
                } else {
                    let max = match parse_bounded_repeat(&self.pattern[d2_start..d2_end], start) {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    if min > max {
                        return Some(Err(RegexError::new(
                            format!("min repeat {} greater than max repeat {}", min, max),
                            Some(start),
                        )));
                    }
                    Some(Ok(BraceQuant {
                        min,
                        max: Some(max),
                        end_pos: p + 1,
                    }))
                }
            }
            _ => None,
        }
    }

    fn parse_item(&mut self, depth: usize) -> Result<ParseItem, RegexError> {
        let off = self.pos;
        match self.peek_byte() {
            Some(b'.') => {
                self.pos += 1;
                Ok(ParseItem::Atom(Ast::Any {
                    dot_all: self.flags.dot_all,
                }))
            }
            Some(b'^') => {
                self.pos += 1;
                let kind = if self.flags.multi_line {
                    AssertKind::StartLine
                } else {
                    AssertKind::StartText
                };
                Ok(ParseItem::Anchor(kind))
            }
            Some(b'$') => {
                self.pos += 1;
                let kind = if self.flags.multi_line {
                    AssertKind::EndLine
                } else {
                    AssertKind::EndText
                };
                Ok(ParseItem::Anchor(kind))
            }
            Some(b'(') => self.parse_group(depth),
            Some(b'[') => {
                let class = self.parse_char_class()?;
                let class_id = self.classes.len();
                self.classes.push(class);
                Ok(ParseItem::Atom(Ast::Class(class_id)))
            }
            Some(b'\\') => self.parse_escape_outside(),
            Some(_) => {
                let ch = self
                    .bump_char()
                    .ok_or_else(|| RegexError::new("unexpected end of pattern", Some(off)))?;
                Ok(ParseItem::Atom(Ast::Literal {
                    ch,
                    case_insensitive: self.flags.case_insensitive,
                }))
            }
            None => Err(RegexError::new("unexpected end of pattern", Some(off))),
        }
    }

    fn parse_group(&mut self, depth: usize) -> Result<ParseItem, RegexError> {
        let open_pos = self.pos;
        self.pos += 1; // consume '('

        if self.peek_byte() == Some(b'?') {
            self.pos += 1; // consume '?'
            match self.peek_byte() {
                None => return Err(RegexError::new("unclosed group", Some(open_pos))),
                Some(b':') => {
                    self.pos += 1; // consume ':'
                    let next_depth = check_depth(depth, open_pos)?;
                    let saved = self.flags;
                    let inner = self.parse_alt(next_depth)?;
                    self.expect_close_paren(open_pos)?;
                    self.flags = saved;
                    return Ok(ParseItem::Atom(inner));
                }
                Some(b'=') => {
                    return Err(RegexError::new(
                        "positive lookahead (?=...) is not supported",
                        Some(open_pos),
                    ));
                }
                Some(b'!') => {
                    return Err(RegexError::new(
                        "negative lookahead (?!...) is not supported",
                        Some(open_pos),
                    ));
                }
                Some(b'<') => {
                    return Err(RegexError::new(
                        "lookbehind or named group (?<...) is not supported",
                        Some(open_pos),
                    ));
                }
                Some(b'>') => {
                    return Err(RegexError::new(
                        "atomic group (?>...) is not supported",
                        Some(open_pos),
                    ));
                }
                Some(b'i' | b'm' | b's' | b'-') => {
                    return self.parse_inline_flags(depth, open_pos);
                }
                Some(_) => {
                    return Err(RegexError::new(
                        "unsupported group extension (?...)",
                        Some(open_pos),
                    ));
                }
            }
        }

        let next_depth = check_depth(depth, open_pos)?;
        let saved = self.flags;
        let inner = self.parse_alt(next_depth)?;
        self.expect_close_paren(open_pos)?;
        self.flags = saved;
        Ok(ParseItem::Atom(inner))
    }

    fn parse_inline_flags(&mut self, depth: usize, open_pos: usize) -> Result<ParseItem, RegexError> {
        const FLAG_I: u8 = 1;
        const FLAG_M: u8 = 2;
        const FLAG_S: u8 = 4;

        let mut add_mask: u8 = 0;
        let mut sub_mask: u8 = 0;
        let mut negating = false;
        let mut seen_after_minus = false;

        loop {
            match self.peek_byte() {
                Some(b'i' | b'm' | b's') => {
                    let bit = match self.bytes[self.pos] {
                        b'i' => FLAG_I,
                        b'm' => FLAG_M,
                        _ => FLAG_S,
                    };
                    self.pos += 1;
                    if negating {
                        if (add_mask & bit) != 0 {
                            return Err(RegexError::new(
                                "inline flag turned both on and off",
                                Some(open_pos),
                            ));
                        }
                        sub_mask |= bit;
                        seen_after_minus = true;
                    } else {
                        add_mask |= bit;
                    }
                }
                Some(b'-') => {
                    if negating {
                        return Err(RegexError::new(
                            "duplicate '-' in inline flags",
                            Some(self.pos),
                        ));
                    }
                    self.pos += 1;
                    negating = true;
                }
                Some(b')') => {
                    if (!negating && add_mask == 0) || (negating && !seen_after_minus) {
                        return Err(RegexError::new("empty inline flags", Some(open_pos)));
                    }
                    self.pos += 1;
                    apply_flag_masks(&mut self.flags, add_mask, sub_mask);
                    return Ok(ParseItem::FlagDirective);
                }
                Some(b':') => {
                    if (!negating && add_mask == 0) || (negating && !seen_after_minus) {
                        return Err(RegexError::new("empty inline flags", Some(open_pos)));
                    }
                    self.pos += 1;
                    let next_depth = check_depth(depth, open_pos)?;
                    let saved = self.flags;
                    apply_flag_masks(&mut self.flags, add_mask, sub_mask);
                    let inner = self.parse_alt(next_depth)?;
                    self.expect_close_paren(open_pos)?;
                    self.flags = saved;
                    return Ok(ParseItem::Atom(inner));
                }
                None => return Err(RegexError::new("unclosed inline flags", Some(open_pos))),
                Some(_) => {
                    return Err(RegexError::new(
                        "unsupported inline flag in (?...)",
                        Some(self.pos),
                    ));
                }
            }
        }
    }

    fn expect_close_paren(&mut self, open_pos: usize) -> Result<(), RegexError> {
        if self.peek_byte() == Some(b')') {
            self.pos += 1;
            Ok(())
        } else {
            Err(RegexError::new("unclosed group '('", Some(open_pos)))
        }
    }

    fn parse_escape_outside(&mut self) -> Result<ParseItem, RegexError> {
        let esc_pos = self.pos;
        self.pos += 1; // consume '\\'
        let Some(ch) = self.bump_char() else {
            return Err(RegexError::new("trailing backslash", Some(esc_pos)));
        };

        let ci = self.flags.case_insensitive;
        match ch {
            'n' => Ok(ParseItem::Atom(Ast::Literal { ch: '\n', case_insensitive: ci })),
            'r' => Ok(ParseItem::Atom(Ast::Literal { ch: '\r', case_insensitive: ci })),
            't' => Ok(ParseItem::Atom(Ast::Literal { ch: '\t', case_insensitive: ci })),
            'f' => Ok(ParseItem::Atom(Ast::Literal { ch: '\x0c', case_insensitive: ci })),
            'v' => Ok(ParseItem::Atom(Ast::Literal { ch: '\x0b', case_insensitive: ci })),
            '0' => {
                if matches!(self.peek_byte(), Some(b'0'..=b'7')) {
                    return Err(RegexError::new(
                        "octal escape \\0xx is not supported",
                        Some(esc_pos),
                    ));
                }
                Ok(ParseItem::Atom(Ast::Literal { ch: '\0', case_insensitive: ci }))
            }
            'x' => {
                let decoded = self.parse_hex2(esc_pos)?;
                Ok(ParseItem::Atom(Ast::Literal {
                    ch: decoded,
                    case_insensitive: ci,
                }))
            }
            'd' => Ok(ParseItem::Atom(Ast::Shorthand(Shorthand::Digit))),
            'D' => Ok(ParseItem::Atom(Ast::Shorthand(Shorthand::NotDigit))),
            'w' => Ok(ParseItem::Atom(Ast::Shorthand(Shorthand::Word))),
            'W' => Ok(ParseItem::Atom(Ast::Shorthand(Shorthand::NotWord))),
            's' => Ok(ParseItem::Atom(Ast::Shorthand(Shorthand::Space))),
            'S' => Ok(ParseItem::Atom(Ast::Shorthand(Shorthand::NotSpace))),
            'A' => Ok(ParseItem::Anchor(AssertKind::StartText)),
            'z' | 'Z' => Ok(ParseItem::Anchor(AssertKind::EndText)),
            'b' => Ok(ParseItem::Anchor(AssertKind::WordBoundary)),
            'B' => Ok(ParseItem::Anchor(AssertKind::NonWordBoundary)),
            '1'..='9' => Err(RegexError::new(
                format!("backreference \\{} is not supported", ch),
                Some(esc_pos),
            )),
            c if c.is_ascii_punctuation() || c == ' ' => Ok(ParseItem::Atom(Ast::Literal {
                ch: c,
                case_insensitive: ci,
            })),
            other => Err(RegexError::new(
                format!("unsupported escape sequence \\{}", other),
                Some(esc_pos),
            )),
        }
    }

    fn parse_escape_in_class(&mut self) -> Result<ClassAtom, RegexError> {
        let esc_pos = self.pos;
        self.pos += 1; // consume '\\'
        let Some(ch) = self.bump_char() else {
            return Err(RegexError::new("trailing backslash in character class", Some(esc_pos)));
        };

        match ch {
            'n' => Ok(ClassAtom::Char('\n')),
            'r' => Ok(ClassAtom::Char('\r')),
            't' => Ok(ClassAtom::Char('\t')),
            'f' => Ok(ClassAtom::Char('\x0c')),
            'v' => Ok(ClassAtom::Char('\x0b')),
            '0' => {
                if matches!(self.peek_byte(), Some(b'0'..=b'7')) {
                    return Err(RegexError::new(
                        "octal escape \\0xx is not supported",
                        Some(esc_pos),
                    ));
                }
                Ok(ClassAtom::Char('\0'))
            }
            'b' => Ok(ClassAtom::Char('\x08')),
            'x' => Ok(ClassAtom::Char(self.parse_hex2(esc_pos)?)),
            'd' => Ok(ClassAtom::Shorthand(Shorthand::Digit)),
            'D' => Ok(ClassAtom::Shorthand(Shorthand::NotDigit)),
            'w' => Ok(ClassAtom::Shorthand(Shorthand::Word)),
            'W' => Ok(ClassAtom::Shorthand(Shorthand::NotWord)),
            's' => Ok(ClassAtom::Shorthand(Shorthand::Space)),
            'S' => Ok(ClassAtom::Shorthand(Shorthand::NotSpace)),
            '1'..='9' => Err(RegexError::new(
                format!("backreference \\{} is not supported in character class", ch),
                Some(esc_pos),
            )),
            c if c.is_ascii_punctuation() || c == ' ' => Ok(ClassAtom::Char(c)),
            other => Err(RegexError::new(
                format!("unsupported escape sequence \\{} in character class", other),
                Some(esc_pos),
            )),
        }
    }

    fn parse_hex2(&mut self, esc_pos: usize) -> Result<char, RegexError> {
        if self.pos + 2 > self.bytes.len() {
            return Err(RegexError::new("incomplete \\xHH hex escape", Some(esc_pos)));
        }
        let b0 = self.bytes[self.pos];
        let b1 = self.bytes[self.pos + 1];
        let (Some(hi), Some(lo)) = (hex_nibble(b0), hex_nibble(b1)) else {
            return Err(RegexError::new("invalid \\xHH hex escape", Some(esc_pos)));
        };
        self.pos += 2;
        Ok(char::from((hi << 4) | lo))
    }

    fn parse_char_class(&mut self) -> Result<CharClass, RegexError> {
        let open_pos = self.pos;
        self.pos += 1; // consume '['

        let negated = if self.peek_byte() == Some(b'^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut builder = CharClassBuilder::new(negated, self.flags.case_insensitive);
        let mut item_count = 0usize;
        let mut first = true;

        loop {
            let Some(b) = self.peek_byte() else {
                return Err(RegexError::new("unclosed character class '['", Some(open_pos)));
            };

            if b == b']' && !first {
                self.pos += 1;
                break;
            }
            first = false;

            let atom_pos = self.pos;
            let atom = if b == b'\\' {
                self.parse_escape_in_class()?
            } else {
                let ch = self
                    .bump_char()
                    .ok_or_else(|| RegexError::new("unclosed character class '['", Some(open_pos)))?;
                ClassAtom::Char(ch)
            };

            // Check for a range `atom-end` (only when '-' is NOT followed immediately by ']').
            if self.peek_byte() == Some(b'-') {
                match self.bytes.get(self.pos + 1) {
                    None => {
                        return Err(RegexError::new(
                            "unclosed character class '['",
                            Some(open_pos),
                        ));
                    }
                    Some(b']') => {
                        // Trailing literal '-' before closing ']'.
                        push_class_atom(&mut builder, atom);
                        self.pos += 1;
                        builder.add_char('-');
                        item_count += 2;
                        continue;
                    }
                    Some(_) => {
                        let dash_pos = self.pos;
                        self.pos += 1; // consume '-'
                        let end_atom = if self.peek_byte() == Some(b'\\') {
                            self.parse_escape_in_class()?
                        } else {
                            let ch = self.bump_char().ok_or_else(|| {
                                RegexError::new("unclosed character class '['", Some(open_pos))
                            })?;
                            ClassAtom::Char(ch)
                        };
                        match (atom, end_atom) {
                            (ClassAtom::Char(lo), ClassAtom::Char(hi)) => {
                                if lo > hi {
                                    return Err(RegexError::new(
                                        format!("reversed character range '{}-{}'", lo, hi),
                                        Some(atom_pos),
                                    ));
                                }
                                builder.add_range(lo, hi);
                                item_count += 1;
                            }
                            _ => {
                                return Err(RegexError::new(
                                    "character range endpoint cannot be a shorthand class",
                                    Some(dash_pos),
                                ));
                            }
                        }
                        continue;
                    }
                }
            }

            push_class_atom(&mut builder, atom);
            item_count += 1;
        }

        if item_count == 0 {
            return Err(RegexError::new("empty character class", Some(open_pos)));
        }

        Ok(builder.build())
    }
}

fn push_class_atom(builder: &mut CharClassBuilder, atom: ClassAtom) {
    match atom {
        ClassAtom::Char(c) => builder.add_char(c),
        ClassAtom::Shorthand(s) => builder.add_shorthand(s),
    }
}

fn check_depth(depth: usize, open_pos: usize) -> Result<usize, RegexError> {
    let next = depth + 1;
    if next > MAX_NESTING_DEPTH {
        return Err(RegexError::new(
            format!("group nesting depth exceeds maximum {}", MAX_NESTING_DEPTH),
            Some(open_pos),
        ));
    }
    Ok(next)
}

fn apply_flag_masks(flags: &mut Flags, add_mask: u8, sub_mask: u8) {
    if (add_mask & 1) != 0 {
        flags.case_insensitive = true;
    }
    if (add_mask & 2) != 0 {
        flags.multi_line = true;
    }
    if (add_mask & 4) != 0 {
        flags.dot_all = true;
    }
    if (sub_mask & 1) != 0 {
        flags.case_insensitive = false;
    }
    if (sub_mask & 2) != 0 {
        flags.multi_line = false;
    }
    if (sub_mask & 4) != 0 {
        flags.dot_all = false;
    }
}

fn parse_bounded_repeat(digits: &str, err_pos: usize) -> Result<usize, RegexError> {
    let mut acc: usize = 0;
    for b in digits.bytes() {
        let d = (b - b'0') as usize;
        acc = acc.saturating_mul(10).saturating_add(d);
        if acc > MAX_REPEAT_COUNT {
            return Err(RegexError::new(
                format!("repeat count exceeds maximum {}", MAX_REPEAT_COUNT),
                Some(err_pos),
            ));
        }
    }
    Ok(acc)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Thompson NFA Compiler
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum State {
    Char {
        ch: char,
        case_insensitive: bool,
        next: usize,
    },
    Any {
        dot_all: bool,
        next: usize,
    },
    Shorthand {
        kind: Shorthand,
        next: usize,
    },
    Class {
        class_id: usize,
        next: usize,
    },
    Assert {
        kind: AssertKind,
        next: usize,
    },
    Split {
        first: usize,
        second: usize,
    },
    Jmp {
        next: usize,
    },
    Match,
}

struct Compiler {
    states: Vec<State>,
    steps: usize,
    flatten_repeats: bool,
}

impl Compiler {
    fn new() -> Self {
        Self {
            states: Vec::new(),
            steps: 0,
            flatten_repeats: true,
        }
    }

    fn bump_step(&mut self) -> Result<(), RegexError> {
        self.steps += 1;
        if self.steps > MAX_COMPILE_STEPS {
            return Err(RegexError::new(
                format!(
                    "compiled NFA exceeded maximum compilation budget ({} states cap)",
                    MAX_NFA_STATES
                ),
                None,
            ));
        }
        Ok(())
    }

    fn emit(&mut self, state: State) -> Result<usize, RegexError> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err(RegexError::new(
                format!("compiled NFA exceeds maximum {} states", MAX_NFA_STATES),
                None,
            ));
        }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    fn compile_node(&mut self, ast: &Ast, next: usize) -> Result<usize, RegexError> {
        self.bump_step()?;
        match ast {
            Ast::Empty => Ok(next),
            Ast::Literal {
                ch,
                case_insensitive,
            } => self.emit(State::Char {
                ch: *ch,
                case_insensitive: *case_insensitive,
                next,
            }),
            Ast::Any { dot_all } => self.emit(State::Any {
                dot_all: *dot_all,
                next,
            }),
            Ast::Shorthand(kind) => self.emit(State::Shorthand { kind: *kind, next }),
            Ast::Class(class_id) => self.emit(State::Class {
                class_id: *class_id,
                next,
            }),
            Ast::Assert(kind) => self.emit(State::Assert { kind: *kind, next }),
            Ast::Concat(nodes) => {
                let mut cur = next;
                for node in nodes.iter().rev() {
                    cur = self.compile_node(node, cur)?;
                }
                Ok(cur)
            }
            Ast::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let Some(last) = iter.next() else {
                    return Ok(next);
                };
                let mut acc = self.compile_node(last, next)?;
                for branch in iter {
                    let left = self.compile_node(branch, next)?;
                    acc = self.emit(State::Split {
                        first: left,
                        second: acc,
                    })?;
                }
                Ok(acc)
            }
            Ast::Repeat {
                node,
                min,
                max,
                lazy,
            } => self.compile_repeat(node, *min, *max, *lazy, next),
        }
    }

    fn compile_repeat(
        &mut self,
        node: &Ast,
        min: usize,
        max: Option<usize>,
        lazy: bool,
        next: usize,
    ) -> Result<usize, RegexError> {
        // Bottom-up flattening of semantically identical bounded nested repeats (e.g.,
        // `((b?){4}){1023}` -> `b{0,4092}` and `((b{2}){4}){1023}` -> `b{8184}`) so optional
        // chains short-circuit directly to `next` instead of cascading through sequential splits.
        let (node, min, max, lazy) = if self.flatten_repeats {
            flatten_repeat(node, min, max, lazy)
        } else {
            (node, min, max, lazy)
        };

        if matches!(node, Ast::Empty) {
            return Ok(next);
        }
        match max {
            Some(max_val) => {
                let opt = max_val - min;
                let mut tail = next;
                for _ in 0..opt {
                    let body = self.compile_node(node, tail)?;
                    tail = if lazy {
                        self.emit(State::Split {
                            first: next,
                            second: body,
                        })?
                    } else {
                        self.emit(State::Split {
                            first: body,
                            second: next,
                        })?
                    };
                }
                let mut cur = tail;
                for _ in 0..min {
                    cur = self.compile_node(node, cur)?;
                }
                Ok(cur)
            }
            None => {
                // Unbounded repetition `{min,}`:
                // For `min == 0` (`*`), entry is `split_id`.
                // For `min >= 1` (`+` or `{min,}`), build `node+` (entry = `body`) and
                // prepend `min - 1` mandatory copies.
                let split_id = self.emit(State::Jmp { next })?;
                let body = self.compile_node(node, split_id)?;
                self.states[split_id] = if lazy {
                    State::Split {
                        first: next,
                        second: body,
                    }
                } else {
                    State::Split {
                        first: body,
                        second: next,
                    }
                };
                if min == 0 {
                    Ok(split_id)
                } else {
                    let mut cur = body;
                    for _ in 1..min {
                        cur = self.compile_node(node, cur)?;
                    }
                    Ok(cur)
                }
            }
        }
    }
}

/// Bottom-up normalization strictly for semantically equivalent bounded `Ast::Repeat`
/// inside bounded `Ast::Repeat`:
/// - Exact inner `{k}` (`k >= 1`, `inner_min == inner_max`) inside exact outer `{m}` -> `{k * m}`.
/// - Bounded zero-lower-bound inner `{0, n1}` (`n1 >= 1`) inside bounded outer `{m2, n2}` when
///   outer is exact (`m2 == n2`, preserving `inner_lazy`) or `inner_lazy == lazy` -> `{0, n1 * n2}`.
///
/// Unbounded (`None`) repeats and `Ast::Alt` nodes are never rewritten so PikeVM epsilon-cycle
/// and alternation branch priorities remain exact.
fn flatten_repeat(
    node: &Ast,
    min: usize,
    max: Option<usize>,
    lazy: bool,
) -> (&Ast, usize, Option<usize>, bool) {
    let Some(outer_max) = max else {
        return (node, min, max, lazy);
    };

    let (inner_node, inner_min, inner_max, inner_lazy) = match node {
        Ast::Repeat {
            node: sub,
            min: sub_min,
            max: sub_max,
            lazy: sub_lazy,
        } => flatten_repeat(sub, *sub_min, *sub_max, *sub_lazy),
        _ => return (node, min, max, lazy),
    };

    let Some(inner_max_val) = inner_max else {
        return (node, min, max, lazy);
    };

    let outer_is_exact = outer_max == min;

    // Exact inner `{k}` (`k >= 1`) inside exact outer `{m}` -> `{k * m}`.
    if inner_min >= 1 && inner_max_val == inner_min && outer_is_exact {
        if let Some(total) = inner_min.checked_mul(min) {
            return (inner_node, total, Some(total), lazy);
        }
        return (node, min, max, lazy);
    }

    // Bounded optional inner `{0, n1}` (`n1 >= 1`) inside bounded outer `{m2, n2}`:
    // - If outer is exact (`m2 == n2`), outer `lazy` has no effect, so preserve `inner_lazy`.
    // - Otherwise require `inner_lazy == lazy`.
    if inner_min == 0 && inner_max_val >= 1 && (outer_is_exact || inner_lazy == lazy) {
        if let Some(combined_max) = inner_max_val.checked_mul(outer_max) {
            let combined_lazy = if outer_is_exact { inner_lazy } else { lazy };
            return (inner_node, 0, Some(combined_max), combined_lazy);
        }
        return (node, min, max, lazy);
    }

    (node, min, max, lazy)
}

// ============================================================================
// PikeVM Linear-Time Executor
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct Thread {
    state: usize,
    start: usize,
}

struct StepCtx {
    pos: usize,
    prev_ch: Option<char>,
    cur_ch: Option<char>,
    text_len: usize,
}

struct VmScratch {
    visited: Vec<u32>,
    epoch: u32,
    stack: Vec<usize>,
    active: Vec<Thread>,
}

impl VmScratch {
    fn new(num_states: usize) -> Self {
        Self {
            visited: vec![0u32; num_states],
            epoch: 0,
            stack: Vec::new(),
            active: Vec::new(),
        }
    }

    fn begin_step(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited.fill(0);
            self.epoch = 1;
        }
        self.active.clear();
    }
}

impl Regex {
    fn run_vm(&self, text: &str, at: usize, stop_at_first_match: bool) -> Option<Match> {
        let mut scratch = VmScratch::new(self.states.len());
        let mut pending: Vec<Thread> = Vec::new();
        let mut next_pending: Vec<Thread> = Vec::new();
        let mut best: Option<Match> = None;

        let mut prev_ch = text[..at].chars().next_back();
        let mut char_iter = text[at..].char_indices();

        loop {
            let (pos, cur_ch) = match char_iter.next() {
                Some((rel, ch)) => (at + rel, Some(ch)),
                None => (text.len(), None),
            };
            let ctx = StepCtx {
                pos,
                prev_ch,
                cur_ch,
                text_len: text.len(),
            };

            scratch.begin_step();

            let mut matched_this_step = false;
            for &thread in &pending {
                if self.add_thread(thread.state, thread.start, &ctx, &mut scratch) {
                    best = Some(Match {
                        start: thread.start,
                        end: pos,
                    });
                    matched_this_step = true;
                    break;
                }
            }

            if !matched_this_step
                && best.is_none()
                && self.add_thread(self.start, pos, &ctx, &mut scratch)
            {
                best = Some(Match {
                    start: pos,
                    end: pos,
                });
                matched_this_step = true;
            }

            if matched_this_step && stop_at_first_match {
                return best;
            }

            if best.is_some() && scratch.active.is_empty() {
                return best;
            }

            let Some(ch) = cur_ch else {
                return best;
            };

            next_pending.clear();
            for &thread in &scratch.active {
                if let Some(next_state) = self.step_char(thread.state, ch) {
                    next_pending.push(Thread {
                        state: next_state,
                        start: thread.start,
                    });
                }
            }

            std::mem::swap(&mut pending, &mut next_pending);
            prev_ch = Some(ch);
        }
    }

    /// Expands epsilon transitions in strict DFS pre-order with generation-stamped
    /// cycle protection. Returns `true` if a `Match` state is reached.
    fn add_thread(
        &self,
        initial: usize,
        start: usize,
        ctx: &StepCtx,
        scratch: &mut VmScratch,
    ) -> bool {
        scratch.stack.clear();
        scratch.stack.push(initial);

        while let Some(state_id) = scratch.stack.pop() {
            // Mark visited on pop (not push) to preserve exact DFS pre-order branch priority.
            if scratch.visited[state_id] == scratch.epoch {
                continue;
            }
            scratch.visited[state_id] = scratch.epoch;

            match self.states[state_id] {
                State::Match => {
                    scratch.stack.clear();
                    return true;
                }
                State::Split { first, second } => {
                    scratch.stack.push(second);
                    scratch.stack.push(first);
                }
                State::Jmp { next } => {
                    scratch.stack.push(next);
                }
                State::Assert { kind, next } => {
                    if check_assert(kind, ctx) {
                        scratch.stack.push(next);
                    }
                }
                State::Char { .. }
                | State::Any { .. }
                | State::Shorthand { .. }
                | State::Class { .. } => {
                    scratch.active.push(Thread {
                        state: state_id,
                        start,
                    });
                }
            }
        }
        false
    }

    fn step_char(&self, state_id: usize, ch: char) -> Option<usize> {
        match self.states[state_id] {
            State::Char {
                ch: target,
                case_insensitive,
                next,
            } => {
                let ok = if case_insensitive {
                    matches_char_ci(ch, target)
                } else {
                    ch == target
                };
                if ok { Some(next) } else { None }
            }
            State::Any { dot_all, next } => {
                if dot_all || ch != '\n' {
                    Some(next)
                } else {
                    None
                }
            }
            State::Shorthand { kind, next } => {
                if kind.matches(ch) {
                    Some(next)
                } else {
                    None
                }
            }
            State::Class { class_id, next } => {
                if self.classes[class_id].matches(ch) {
                    Some(next)
                } else {
                    None
                }
            }
            State::Assert { .. } | State::Split { .. } | State::Jmp { .. } | State::Match => None,
        }
    }
}

fn check_assert(kind: AssertKind, ctx: &StepCtx) -> bool {
    match kind {
        AssertKind::StartText => ctx.pos == 0,
        AssertKind::StartLine => ctx.pos == 0 || ctx.prev_ch == Some('\n'),
        AssertKind::EndText => ctx.pos == ctx.text_len,
        AssertKind::EndLine => ctx.pos == ctx.text_len || ctx.cur_ch == Some('\n'),
        AssertKind::WordBoundary => is_word_opt(ctx.prev_ch) != is_word_opt(ctx.cur_ch),
        AssertKind::NonWordBoundary => is_word_opt(ctx.prev_ch) == is_word_opt(ctx.cur_ch),
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn is_word_opt(ch: Option<char>) -> bool {
    ch.is_some_and(is_word_char)
}

fn ranges_contain(ranges: &[(char, char)], ch: char) -> bool {
    ranges
        .binary_search_by(|&(lo, hi)| {
            if ch < lo {
                Ordering::Greater
            } else if ch > hi {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

fn single_lower(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return Some(ch.to_ascii_lowercase());
    }
    let mut it = ch.to_lowercase();
    match (it.next(), it.next()) {
        (Some(low), None) => Some(low),
        _ => None,
    }
}

fn single_upper(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return Some(ch.to_ascii_uppercase());
    }
    let mut it = ch.to_uppercase();
    match (it.next(), it.next()) {
        (Some(up), None) => Some(up),
        _ => None,
    }
}

/// Computes the two-hop simple case-fold closure of `ch`:
/// `{ch, lower(ch), upper(ch), upper(lower(ch)), lower(upper(ch))}`.
fn case_fold_variants(ch: char) -> [Option<char>; 5] {
    let mut out = [None; 5];
    let mut len = 0usize;
    let mut push = |c: char| {
        if !out[..len].contains(&Some(c)) {
            out[len] = Some(c);
            len += 1;
        }
    };
    push(ch);
    if ch.is_ascii() {
        push(ch.to_ascii_lowercase());
        push(ch.to_ascii_uppercase());
        return out;
    }
    let lo = single_lower(ch);
    let up = single_upper(ch);
    if let Some(c) = lo {
        push(c);
        if let Some(cu) = single_upper(c) {
            push(cu);
        }
    }
    if let Some(c) = up {
        push(c);
        if let Some(cl) = single_lower(c) {
            push(cl);
        }
    }
    out
}

fn matches_char_ci(input: char, target: char) -> bool {
    if input == target {
        return true;
    }
    if input.is_ascii() && target.is_ascii() {
        return input.eq_ignore_ascii_case(&target);
    }
    let a = case_fold_variants(input);
    let b = case_fold_variants(target);
    for ca in a.into_iter().flatten() {
        for cb in b.into_iter().flatten() {
            if ca == cb {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_with_flatten(pattern: &str, flatten_repeats: bool) -> Regex {
        let mut parser = Parser::new(pattern);
        let ast = parser.parse().expect("pattern should parse");
        let classes = parser.classes;
        let mut compiler = Compiler {
            states: Vec::new(),
            steps: 0,
            flatten_repeats,
        };
        let match_state = compiler.emit(State::Match).expect("emit match");
        let start = compiler
            .compile_node(&ast, match_state)
            .expect("compile ast");
        Regex {
            pattern: pattern.to_owned(),
            states: compiler.states,
            classes,
            start,
        }
    }

    #[test]
    fn asymmetric_case_fold_table_is_complete_sorted_and_deduped() {
        // Strictly sorted implies strictly deduplicated.
        for pair in ASYMMETRIC_CASE_FOLD_CHARS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "ASYMMETRIC_CASE_FOLD_CHARS must be strictly sorted and deduplicated: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }

        let mut expected = Vec::new();
        for cp in 0x80u32..=0x10ffffu32 {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let vc = case_fold_variants(ch);
            let is_asymmetric = vc
                .into_iter()
                .flatten()
                .any(|v| !case_fold_variants(v).contains(&Some(ch)));
            if is_asymmetric {
                expected.push(ch);
            }
        }
        assert_eq!(
            ASYMMETRIC_CASE_FOLD_CHARS,
            expected.as_slice(),
            "ASYMMETRIC_CASE_FOLD_CHARS must match every asymmetric Unicode scalar in 0x80..=0x10ffff"
        );
    }

    #[test]
    fn flatten_repeat_matches_unflattened_pikevm_exhaustively() {
        let quants = [
            "{0}", "{1}", "{2}", "{0,1}", "{0,2}", "{1,2}", "{2,3}", "?", "??", "{0,2}?",
            "{1,2}?", "{2}?", "*", "*?", "+", "+?",
        ];
        let atoms = ["a", "(?:a|ab)", "(?:a{2,3})"];
        let suffixes = ["", "b", "a", "$"];
        let haystacks = ["", "a", "aa", "aaa", "aaaa", "aaaaa", "ab", "aab", "aaab", "aba"];

        for atom in atoms {
            for q_in in quants {
                for q_out in quants {
                    for suffix in suffixes {
                        let pat = format!("({atom}{q_in}){q_out}{suffix}");
                        let flat = compile_with_flatten(&pat, true);
                        let raw = compile_with_flatten(&pat, false);
                        for &s in &haystacks {
                            assert_eq!(
                                flat.find(s),
                                raw.find(s),
                                "flatten_repeat mismatch on pattern={pat:?} input={s:?}"
                            );
                            assert_eq!(
                                flat.is_match(s),
                                raw.is_match(s),
                                "flatten_repeat is_match mismatch on pattern={pat:?} input={s:?}"
                            );
                        }
                    }
                }
            }
        }

        // Also check 3-level nested patterns explicitly against unflattened PikeVM
        let nested3 = [
            "((a??)?)+",
            "((a??)?)+b",
            "((?:|a)?)+",
            "((?:|a)?)+b",
            "((a*?){0,2})+",
            "((a*?){0,2})+b",
            "((a*?)*){2}",
            "((a??){2})",
            "((a??){2})b",
            "((a?){2})?",
            "^((a{2,3})?){2}$",
            "((a?){2}){3}",
            "((a??){2}){3}b",
            "((a{2}){2}){2}",
        ];
        for pat in nested3 {
            let flat = compile_with_flatten(pat, true);
            let raw = compile_with_flatten(pat, false);
            for &s in &haystacks {
                assert_eq!(
                    flat.find(s),
                    raw.find(s),
                    "3-level flatten_repeat mismatch on pattern={pat:?} input={s:?}"
                );
            }
        }
    }
}
