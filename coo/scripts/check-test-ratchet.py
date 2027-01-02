#!/usr/bin/env python3
"""Test-First Commit Ratchet checker (pure Python stdlib).

Checks a git commit range (`--base <ref> --head <ref>`) to verify that when
implementation files change:
  1. Separate test files were introduced/updated in an earlier commit than the
     impl commit (`test_commit_before_impl`), OR a Rust `.rs` file diff lies
     100% strictly inside provably test-only `#[cfg(test)]` / `#[cfg(all(test, ...))]`
     items (classified fail-closed as test-only when production tokens are
     byte-for-byte identical), OR a Rust `.rs` impl commit adds inline
     `#[cfg(test)]` / `#[test]` unit tests or assertions inside a real inline
     test block.
  2. Locked test files are NOT modified in the same commit as implementation
     (`tests_modified_with_impl`) or weakened afterwards
     (`test_assertions_removed`, `test_modified_after_impl` when assertion lines
     are removed). Inline Rust test blocks are checked for net assertion removal
     (`test_assertions_removed`) and tautologies too.
  3. If an impl commit has neither a prior standalone/pure-`#[cfg(test)]` test
     commit nor inline Rust tests, fails with `no_test_first_commit` unless
     `--allow-no-tests` is passed OR every such untested impl commit carries an
     explicit commit trailer `Ratchet-Skip: <reason>` (minimum 12 chars). Note:
     `Ratchet-Skip` can NEVER bypass `test_assertions_removed`,
     `tests_modified_with_impl`, `tautology_assertion`, or
     `test_modified_after_impl`.
  4. Whole-file legacy test retirement during migrations is permitted ONLY via
     a strict final-paragraph RFC822 trailer `Test-Retire: <reason>` (>= 20
     non-whitespace chars, >= 12 ASCII/CJK letters, >= 6 unique chars, no
     placeholders/boilerplate), AND ONLY when ALL FIVE conditions hold together:
     (a) valid final-paragraph `Test-Retire:` trailer on commit C,
     (b) commit C touches ZERO impl files (`not i_files`),
     (c) the retired test file has exact git diff status `'D'` in commit C
         (under `-M`, never `'M'`/`'R'`) and stays deleted (`'D'` under `-M`)
         across `merge-base(base, head)..head`,
     (d) the push range (`merge-base(base, head)..head`) ALSO deletes >= 1
         production impl file (via `diff-tree --no-commit-id --name-status -r -M`,
         failing closed if `merge-base` does not exist),
     (e) `tautology_assertion` is NEVER bypassed.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

IMPL_EXTS = {".rs", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".go", ".c", ".cpp"}
_TEST_SUFFIXES = (
    "_test.py",
    "_test.rs",
    "_test.go",
    ".test.js",
    ".test.mjs",
    ".test.cjs",
    ".test.ts",
    ".test.jsx",
    ".test.tsx",
    ".spec.js",
    ".spec.mjs",
    ".spec.cjs",
    ".spec.ts",
    ".spec.jsx",
    ".spec.tsx",
)
C_STYLE_COMMENT_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go", ".c", ".cpp"}
JS_STRING_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_REGEX_PREV_WORDS = {
    "return",
    "case",
    "throw",
    "in",
    "of",
    "typeof",
    "yield",
    "await",
    "else",
    "do",
    "void",
    "delete",
    "new",
}

# Statement/expression positions where a real assertion call can appear (excludes imports, decls, comments, strings).
# Why: require `\s+` after keywords so identifiers like `doassert(x)` or `elseassert.ok(true)` cannot match.
_STMT_PREFIX = r"(?:(?:^|[;{}:,(\[]|=>|\)|&&|\|\||\?)\s*|\b(?:else|do|return|await|void)\s+)"
_NODE_ASSERT_TARGET = r"(?!console\.assert\b)(?:[A-Za-z_$]\w*\.)?assert(?:\.strict)?"
_NODE_OK_TARGET = r"(?:(?!console\.assert\b)(?:[A-Za-z_$]\w*\.)?assert(?:\.strict)?\.ok|assert(?:\.strict)?)"
_NODE_EQ_METHODS = r"(?:equal|strictEqual|deepEqual|deepStrictEqual|partialDeepStrictEqual)"
_NODE_DEEP_EQ_METHODS = r"(?:deepEqual|deepStrictEqual|partialDeepStrictEqual)"

ASSERT_RE = re.compile(
    # Python `assert <expr>` statement (scoped to `.py`/extensionless in `_line_has_assertion`).
    r"(?:^|[;:])\s*(?P<tok_py>assert)\s+(?!(?:from|as)\b|[=},;:\])])\S"
    # Node `node:assert` / `node:assert/strict` (and `node:test` `t.assert.<method>(`; also matches `assert.strict(`).
    # Lowercase method start `[a-z]` excludes constructors like `assert.AssertionError(` / `assert.CallTracker(`.
    + r"|" + _STMT_PREFIX + r"(?P<tok_node>" + _NODE_ASSERT_TARGET + r"\.[a-z]\w*)\s*\("
    # Bare callable `assert(` (Node default export, Python `assert(...)`, or C/C++ `assert(...)`).
    + r"|" + _STMT_PREFIX + r"(?P<tok_call>assert)\s*\("
    # Rust assertion macros.
    + r"|(?P<tok_rs>\b(?:assert_eq|assert_ne|assert))\s*!"
    # Python unittest `self.assert*(`.
    + r"|(?P<tok_ut>\bself\.assert\w*)\s*\("
    # Jest / Vitest / Chai / Rust `expect(`.
    + r"|(?P<tok_exp>\bexpect)\s*\("
    # ops-eval / selftest failure markers.
    + r"|(?P<tok_fail>\breturn)\s+[\"']FAIL[\"']"
    + r"|(?P<tok_sf>\bSELFTEST_FAIL\b)"
)

_JS_NUM = (
    r"[+-]?(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+"
    r"|(?:[0-9][0-9_]*(?:\.[0-9_]+)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9_]+)?)n?"
)
_JS_NONZERO_NUM = (
    r"[+-]?(?:0[xX][0-9a-fA-F_]*[1-9a-fA-F][0-9a-fA-F_]*"
    r"|0[bB][01_]*1[01_]*"
    r"|0[oO][0-7_]*[1-7][0-7_]*"
    r"|(?:[1-9][0-9_]*(?:\.[0-9_]+)?|0?\.[0-9_]*[1-9][0-9_]*)(?:[eE][+-]?[0-9_]+)?)n?"
)
_JS_DQ = r'"(?:[^"\\]|\\.)*"'
_JS_SQ = r"'(?:[^'\\]|\\.)*'"
_JS_BQ = r"`(?:[^`\\$]|\\.|\$(?!\{))*`"
_JS_DQ_NE = r'"(?:[^"\\]|\\.)+"'
_JS_SQ_NE = r"'(?:[^'\\]|\\.)+'"
_JS_BQ_NE = r"`(?:[^`\\$]|\\.|\$(?!\{))+`"

_NODE_TAUT_OK_ARG = (
    r"(?:"
    + r"true\b|!\s*(?:false\b|0n?(?![\w$.])|\"\"|''|``|null\b|undefined\b)|!!\s*(?:true\b|1n?(?![\w$.]))"
    + r"|" + _JS_NONZERO_NUM + r"(?![\w$.])"
    + r"|" + _JS_DQ_NE + r"|" + _JS_SQ_NE + r"|" + _JS_BQ_NE
    + r"|\{\s*\}|\[\s*\]"
    + r"|(?P<ok_kw>true|false|null|undefined)\s*===?\s*(?P=ok_kw)\b"
    + r"|(?P<ok_num>" + _JS_NUM + r")\s*===?\s*(?P=ok_num)(?![\w$.])"
    + r"|(?P<ok_dq>" + _JS_DQ + r")\s*===?\s*(?P=ok_dq)"
    + r"|(?P<ok_sq>" + _JS_SQ + r")\s*===?\s*(?P=ok_sq)"
    + r"|(?P<ok_bq>" + _JS_BQ + r")\s*===?\s*(?P=ok_bq)"
    + r")"
)
_NODE_TAUT_PRIM_EQ_PAIR = (
    r"(?:"
    + r"(?P<eq_kw>true|false|null|undefined)\s*,\s*(?P=eq_kw)\b"
    + r"|(?P<eq_num>" + _JS_NUM + r")\s*,\s*(?P=eq_num)(?![\w$.])"
    + r"|(?P<eq_dq>" + _JS_DQ + r")\s*,\s*(?P=eq_dq)"
    + r"|(?P<eq_sq>" + _JS_SQ + r")\s*,\s*(?P=eq_sq)"
    + r"|(?P<eq_bq>" + _JS_BQ + r")\s*,\s*(?P=eq_bq)"
    + r'|"(?P<eq_x1>[^"\'\\]*)"\s*,\s*\'(?P=eq_x1)\''
    + r"|'(?P<eq_x2>[^\"'\\]*)'\s*,\s*\"(?P=eq_x2)\""
    + r")"
)
# Why: `assert.strictEqual({}, {})` throws in JS (reference inequality); only deep equality on `{}`/`[]` is tautological.
_NODE_TAUT_DEEP_CONTAINER_PAIR = r"(?:\{\s*\}\s*,\s*\{\s*\}|\[\s*\]\s*,\s*\[\s*\])"

# Match literal always-true assertions (scoped per language in `_line_has_tautology`) so agents cannot game the ratchet.
TAUTOLOGY_ASSERT_RE = re.compile(
    # Python tautologies (allow trailing whitespace after comment stripping, `,`, `:`, `;`, `#`, or EOL).
    r"(?:^|[;{:](?!\s*[\"']))\s*(?P<tok_py_taut>"
    + r"assert\s+True\b\s*(?:[,:;#]|$)"
    + r"|assert\s*\(\s*True\s*\)\s*(?:[,:;#]|$)"
    + r")"
    # Rust tautologies (allow trailing whitespace after comment stripping, `,`, `;`, `)`, `}`, or format msg `,`).
    + r"|(?:^|[;{](?!\s*[\"']))\s*(?P<tok_rs_taut>assert!\s*\(\s*true\s*(?:\)\s*(?:[,;)}]|$)|,))"
    # Node `node:assert` / `node:assert/strict` tautologies (scoped strictly to JS/TS extensions).
    + r"|" + _STMT_PREFIX + r"(?P<tok_nok>" + _NODE_OK_TARGET + r")\s*\(\s*" + _NODE_TAUT_OK_ARG + r"\s*[,)]"
    + r"|" + _STMT_PREFIX + r"(?P<tok_neq>" + _NODE_ASSERT_TARGET + r"\." + _NODE_EQ_METHODS + r")\s*\(\s*" + _NODE_TAUT_PRIM_EQ_PAIR + r"\s*[,)]"
    + r"|" + _STMT_PREFIX + r"(?P<tok_ndeq>" + _NODE_ASSERT_TARGET + r"\." + _NODE_DEEP_EQ_METHODS + r")\s*\(\s*" + _NODE_TAUT_DEEP_CONTAINER_PAIR + r"\s*[,)]"
    + r"|" + _STMT_PREFIX + r"(?P<tok_nif>" + _NODE_ASSERT_TARGET + r"\.ifError)\s*\(\s*(?:null|undefined)\s*[,)]"
    + r"|" + _STMT_PREFIX + r"(?P<tok_ndt>" + _NODE_ASSERT_TARGET + r"\.doesNot(?:Throw|Reject))\s*\(\s*(?:async\s*)?(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*\{\s*\}\s*[,)]"
)
RATCHET_SKIP_RE = re.compile(r"^Ratchet-Skip:\s*(\S.{11,})$", re.MULTILINE)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Strict final-paragraph RFC822 trailer parsing & validation for `Test-Retire:` (matching check-wave-guard.py).
_TRAILER_KEY_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$")
_CHERRY_PICK_TRAILER_RE = re.compile(r"^\(cherry picked from commit [0-9a-f]+\)$")
_TEMPLATE_PLACEHOLDER_RE = re.compile(r"<[^>\n]{1,120}>")

MIN_TEST_RETIRE_NON_WS = 20
MIN_TEST_RETIRE_LETTERS = 12
MIN_TEST_RETIRE_UNIQUE = 6

_TEST_RETIRE_BOILERPLATE_EXACT = frozenset(
    {
        "todo",
        "tbd",
        "wip",
        "fixme",
        "xxx",
        "placeholder",
        "placeholderreason",
        "placeholderreasonhere",
        "example",
        "examplereason",
        "examplereasonhere",
        "dummy",
        "dummyreason",
        "sample",
        "samplereason",
        "skip",
        "skiptest",
        "skiptests",
        "skipratchet",
        "skipcheck",
        "bypass",
        "bypassratchet",
        "bypasstestratchet",
        "override",
        "overrideratchet",
        "ignore",
        "disable",
        "none",
        "na",
        "idk",
        "noreason",
        "justbecause",
        "trustme",
        "temp",
        "temporary",
        "test",
        "testing",
        "cleanup",
        "refactor",
        "delete",
        "deleted",
        "retire",
        "retired",
        "removetests",
        "deletetests",
        "loremipsum",
    }
)
_TEST_RETIRE_BOILERPLATE_PREFIX_RE = re.compile(
    r"^(?:todo|tbd|wip|fixme|placeholder|example|dummy|sample|skip|none|n/?a|bypass|override|ignore|disable|no\s+reason|just\s+because|trust\s+me)\b",
    re.IGNORECASE,
)
_TEST_RETIRE_PLACEHOLDER_WORD_RE = re.compile(
    r"(?<![/._-])\b(?:todo|tbd|wip|fixme|placeholder|example|dummy|skip|none|lorem\s+ipsum)\b(?![/._-])",
    re.IGNORECASE,
)
_TEST_RETIRE_BOILERPLATE_PHRASE_RE = re.compile(
    r"\b(?:example\s+(?:reason|message|text|trailer|only)|no\s+reason|just\s+because|trust\s+me|not\s+applicable)\b",
    re.IGNORECASE,
)
_TEST_RETIRE_BYPASS_RE = re.compile(
    r"\b(?:bypass|skip|override|ignore|disable)\s+(?:the\s+)?(?:test[\s-]?)?(?:ratchet|guard|check|hook)\b",
    re.IGNORECASE,
)


def is_test_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    parts = norm.split("/")
    name = parts[-1]
    if "tests" in parts[:-1] or "__tests__" in parts[:-1]:
        return True
    if name.startswith("test_") or name.endswith(_TEST_SUFFIXES):
        return True
    if name in ("ops-eval.py", "check-test-ratchet.py") or "selftest" in name:
        return True
    return False


def is_impl_file(rel_path: str) -> bool:
    if is_test_file(rel_path):
        return False
    p = pathlib.PurePosixPath(rel_path.replace("\\", "/"))
    return p.suffix.lower() in IMPL_EXTS


def _match_rust_raw_open(line: str, i: int) -> tuple[int, int] | None:
    """If `line[i:]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), return `(end_idx, hashes)`."""
    if i > 0 and (line[i - 1].isalnum() or line[i - 1] == "_"):
        return None
    n = len(line)
    if line[i] == "r":
        j = i + 1
    elif line[i] in ("b", "c") and i + 1 < n and line[i + 1] == "r":
        j = i + 2
    else:
        return None
    hashes = 0
    while j < n and line[j] == "#":
        hashes += 1
        j += 1
    if j < n and line[j] == '"':
        return j + 1, hashes
    return None


class _RustToken:
    __slots__ = ("kind", "text", "start_line", "end_line")

    def __init__(self, kind: str, text: str, start_line: int, end_line: int) -> None:
        self.kind = kind
        self.text = text
        self.start_line = start_line
        self.end_line = end_line


class _RustGroup:
    __slots__ = ("open_ch", "close_ch", "children", "start_line", "end_line")

    def __init__(
        self,
        open_ch: str,
        close_ch: str,
        children: list[_RustToken | _RustGroup],
        start_line: int,
        end_line: int,
    ) -> None:
        self.open_ch = open_ch
        self.close_ch = close_ch
        self.children = children
        self.start_line = start_line
        self.end_line = end_line


class RustCfgTestInfo:
    __slots__ = ("cfg_test_lines", "test_attr_lines", "non_test_code_lines", "prod_tokens")

    def __init__(
        self,
        cfg_test_lines: set[int],
        test_attr_lines: set[int],
        non_test_code_lines: set[int],
        prod_tokens: tuple[tuple[str, str], ...],
    ) -> None:
        self.cfg_test_lines = cfg_test_lines
        self.test_attr_lines = test_attr_lines
        self.non_test_code_lines = non_test_code_lines
        self.prod_tokens = prod_tokens


_RUST_HEX_CHARS = set("0123456789abcdefABCDEF")
_RUST_MATCHING_CLOSE = {"(": ")", "[": "]", "{": "}"}
_RUST_PUNCT_CHARS = set("#!;,=:<>.?")
_RUST_MAX_NESTING_DEPTH = 256
_RUST_MAX_CFG_PRED_DEPTH = 64


def _split_lf_lines(s: str) -> list[str]:
    """Split strictly on LF (`\\n`) so line numbers match git diff (never split on `\\x0c`/`\\u2028`/`\\u2029`/bare `\\r`)."""
    if not s:
        return []
    lines = s.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines]


def _match_rust_char_literal(source: str, i: int) -> int | None:
    """If `source[i:]` starts a valid Rust char or byte-char literal (`'x'`, `'\\u{7d}'`, `b'}'`), return end index."""
    n = len(source)
    q = i
    if source[i] == "b" and i + 1 < n and source[i + 1] == "'":
        if i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"):
            return None
        q = i + 1
    elif source[i] != "'":
        return None

    if q + 1 >= n:
        return None
    c1 = source[q + 1]
    if c1 == "\\":
        if q + 2 >= n:
            return None
        esc = source[q + 2]
        if esc in ("'", '"', "\\", "n", "r", "t", "0"):
            if q + 3 < n and source[q + 3] == "'":
                return q + 4
            return None
        if esc == "x":
            if (
                q + 5 < n
                and source[q + 3] in _RUST_HEX_CHARS
                and source[q + 4] in _RUST_HEX_CHARS
                and source[q + 5] == "'"
            ):
                return q + 6
            return None
        if esc == "u" and q == i:
            if q + 4 < n and source[q + 3] == "{":
                j = q + 4
                hex_count = 0
                while j < n and j - (q + 4) <= 24 and source[j] != "}":
                    if source[j] in _RUST_HEX_CHARS:
                        hex_count += 1
                    elif source[j] != "_":
                        return None
                    j += 1
                if hex_count > 0 and j + 1 < n and source[j] == "}" and source[j + 1] == "'":
                    return j + 2
            return None
        return None
    if c1 in ("'", "\n", "\r", "\t"):
        return None
    if q + 2 < n and source[q + 2] == "'":
        return q + 3
    return None


def _tokenize_rust(source: str) -> list[_RustToken | _RustGroup] | None:
    """Lex Rust source into a balanced token tree, ignoring comments and string/char contents.

    Returns `None` on NUL bytes, excessive nesting (>256), unclosed comments/strings/raw strings,
    or unbalanced delimiters (fail-closed).
    """
    if "\x00" in source:
        return None
    if source.startswith("\ufeff"):
        source = source[1:]
    n = len(source)
    i = 0
    line = 1
    root: list[_RustToken | _RustGroup] = []
    stack: list[tuple[str, str, int, list[_RustToken | _RustGroup]]] = []
    cur = root

    while i < n:
        ch = source[i]
        if ch in " \t\r\n\f\v":
            if ch == "\n":
                line += 1
            i += 1
            continue

        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment `//...`
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment `/* ... /* ... */ ... */`
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                c = source[i]
                c2 = source[i + 1] if i + 1 < n else ""
                if c == "/" and c2 == "*":
                    depth += 1
                    i += 2
                elif c == "*" and c2 == "/":
                    depth -= 1
                    i += 2
                else:
                    if c == "\n":
                        line += 1
                    i += 1
            if depth != 0:
                return None
            continue

        # Raw string literal `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        raw_open = _match_rust_raw_open(source, i)
        if raw_open is not None:
            start_i = i
            start_line = line
            i, hashes = raw_open
            closed = False
            close_seq = "#" * hashes
            while i < n:
                c = source[i]
                if c == '"':
                    end_close = i + 1 + hashes
                    if end_close <= n and source[i + 1 : end_close] == close_seq:
                        i = end_close
                        closed = True
                        break
                if c == "\n":
                    line += 1
                i += 1
            if not closed:
                return None
            cur.append(_RustToken("LIT", source[start_i:i], start_line, line))
            continue

        # Char or byte-char literal (`'x'`, `'\u{7d}'`, `b'}'`) or Rust lifetime/label (`'static`, `'a`, `'r#type`, `'_`)
        if ch == "'" or (ch == "b" and nxt == "'"):
            char_end = _match_rust_char_literal(source, i)
            if char_end is not None:
                cur.append(_RustToken("LIT", source[i:char_end], line, line))
                i = char_end
                continue
            if (
                ch == "'"
                and i + 3 < n
                and source[i + 1 : i + 3] == "r#"
                and (source[i + 3].isalpha() or source[i + 3] == "_")
            ):
                start_i = i
                i += 4
                while i < n and (source[i].isalnum() or source[i] == "_"):
                    i += 1
                cur.append(_RustToken("LIFETIME", source[start_i:i], line, line))
                continue
            if ch == "'" and i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_"):
                start_i = i
                i += 2
                while i < n and (source[i].isalnum() or source[i] == "_"):
                    i += 1
                cur.append(_RustToken("LIFETIME", source[start_i:i], line, line))
                continue

        # Normal, byte, or C string literal (`"..."`, `b"..."`, `c"..."`)
        if ch == '"' or (
            ch in ("b", "c")
            and nxt == '"'
            and not (i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            start_i = i
            start_line = line
            i += 2 if ch in ("b", "c") else 1
            closed = False
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 >= n:
                        return None
                    if source[i + 1] == "\n":
                        line += 1
                    elif source[i + 1] == "\r" and i + 2 < n and source[i + 2] == "\n":
                        line += 1
                        i += 3
                        continue
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                i += 1
            if not closed:
                return None
            cur.append(_RustToken("LIT", source[start_i:i], start_line, line))
            continue

        # Raw identifier `r#<ident>` (prevent `#` from ever looking like an attribute introducer)
        if (
            ch == "r"
            and nxt == "#"
            and i + 2 < n
            and (source[i + 2].isalpha() or source[i + 2] == "_")
            and not (i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            start_i = i
            i += 3
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            cur.append(_RustToken("IDENT", source[start_i:i], line, line))
            continue

        # Identifier
        if ch.isalpha() or ch == "_":
            start_i = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            cur.append(_RustToken("IDENT", source[start_i:i], line, line))
            continue

        # Delimiters
        if ch in _RUST_MATCHING_CLOSE:
            if len(stack) >= _RUST_MAX_NESTING_DEPTH:
                return None
            new_children: list[_RustToken | _RustGroup] = []
            stack.append((ch, _RUST_MATCHING_CLOSE[ch], line, new_children))
            cur = new_children
            i += 1
            continue
        if ch in (")", "]", "}"):
            if not stack or stack[-1][1] != ch:
                return None
            open_ch, close_ch, start_line, children = stack.pop()
            parent = stack[-1][3] if stack else root
            parent.append(_RustGroup(open_ch, close_ch, children, start_line, line))
            cur = parent
            i += 1
            continue

        if ch in _RUST_PUNCT_CHARS:
            cur.append(_RustToken("PUNCT", ch, line, line))
            i += 1
            continue

        cur.append(_RustToken("OTHER", ch, line, line))
        i += 1

    if stack:
        return None
    return root


def _is_rust_ident(tt: _RustToken | _RustGroup, text: str | None = None) -> bool:
    return isinstance(tt, _RustToken) and tt.kind == "IDENT" and (text is None or tt.text == text)


def _is_rust_punct(tt: _RustToken | _RustGroup, text: str) -> bool:
    return isinstance(tt, _RustToken) and tt.kind == "PUNCT" and tt.text == text


def _is_rust_group(tt: _RustToken | _RustGroup, open_ch: str) -> bool:
    return isinstance(tt, _RustGroup) and tt.open_ch == open_ch


def _parse_rust_path(tts: list[_RustToken | _RustGroup], pos: int) -> tuple[str, int] | None:
    """Parse `[::] ident (:: ident)*` starting at `pos`."""
    n = len(tts)
    j = pos
    parts: list[str] = []
    if j + 1 < n and _is_rust_punct(tts[j], ":") and _is_rust_punct(tts[j + 1], ":"):
        parts.append("")
        j += 2
    if j >= n or not _is_rust_ident(tts[j]):
        return None
    parts.append(tts[j].text)  # type: ignore[union-attr]
    j += 1
    while j + 2 < n and _is_rust_punct(tts[j], ":") and _is_rust_punct(tts[j + 1], ":") and _is_rust_ident(tts[j + 2]):
        parts.append(tts[j + 2].text)  # type: ignore[union-attr]
        j += 3
    return "::".join(parts), j


def _eval_rust_cfg_pred(
    tts: list[_RustToken | _RustGroup],
    pos: int,
    depth: int = 0,
) -> tuple[bool, bool, bool, int] | None:
    """Evaluate a Rust `cfg(...)` predicate assuming `test = False` (production build).

    Returns `(can_be_true_in_prod, can_be_false_in_prod, uses_test_ident, next_pos)` or `None` on syntax error.
    """
    if depth >= _RUST_MAX_CFG_PRED_DEPTH:
        return None
    parsed = _parse_rust_path(tts, pos)
    if parsed is None:
        return None
    name, j = parsed
    n = len(tts)

    # Combinator: `all(...)`, `any(...)`, `not(...)`
    if j < n and _is_rust_group(tts[j], "("):
        if name not in ("all", "any", "not"):
            return None
        inner = tts[j].children  # type: ignore[union-attr]
        args: list[tuple[bool, bool, bool]] = []
        k = 0
        while k < len(inner):
            sub = _eval_rust_cfg_pred(inner, k, depth + 1)
            if sub is None:
                return None
            args.append((sub[0], sub[1], sub[2]))
            k = sub[3]
            if k < len(inner):
                if not _is_rust_punct(inner[k], ","):
                    return None
                k += 1
        j += 1
        if name == "not":
            if len(args) != 1:
                return None
            ct, cf, ut = args[0]
            return cf, ct, ut, j
        if name == "all":
            if not args:
                return True, False, False, j
            return all(a[0] for a in args), any(a[1] for a in args), any(a[2] for a in args), j
        # name == "any"
        if not args:
            return False, True, False, j
        return any(a[0] for a in args), all(a[1] for a in args), any(a[2] for a in args), j

    # Key-value predicate: `feature = "test"`, `target_os = "linux"` -> never test-only.
    if j < n and _is_rust_punct(tts[j], "="):
        if j + 1 >= n or not (isinstance(tts[j + 1], _RustToken) and tts[j + 1].kind == "LIT"):
            return None
        return True, True, False, j + 2

    # Bare atom: only bare `test` is guaranteed False in production.
    if name == "test":
        return False, True, True, j
    return True, True, False, j


def _is_cfg_test_attr(attr_tts: list[_RustToken | _RustGroup]) -> bool:
    """Return True iff outer attribute `#[...]` is a provably test-only `cfg(...)` predicate."""
    if len(attr_tts) != 2 or not _is_rust_ident(attr_tts[0], "cfg") or not _is_rust_group(attr_tts[1], "("):
        return False
    inner = attr_tts[1].children  # type: ignore[union-attr]
    if not inner:
        return False
    ev = _eval_rust_cfg_pred(inner, 0)
    if ev is None:
        return False
    can_true_prod, _can_false_prod, uses_test, next_pos = ev
    if next_pos != len(inner):
        return False
    return (not can_true_prod) and uses_test


def _is_test_attr(attr_tts: list[_RustToken | _RustGroup]) -> bool:
    """Return True iff outer attribute `#[...]` is `#[test]` or `#[*::test(...)]`."""
    parsed = _parse_rust_path(attr_tts, 0)
    if parsed is None:
        return False
    name, j = parsed
    if name.split("::")[-1] != "test":
        return False
    if j == len(attr_tts):
        return True
    if j + 1 == len(attr_tts) and _is_rust_group(attr_tts[j], "("):
        return True
    return False


_RUST_SEMICOLON_FORBIDDEN = {"pub", "mod", "struct", "enum", "union", "trait", "use"}
_RUST_USE_FORBIDDEN = {"pub", "fn", "mod", "struct", "enum", "union", "trait", "impl", "static", "const", "type", "extern"}
_RUST_FN_HEADER_FORBIDDEN = {"pub", "mod", "struct", "enum", "union", "trait", "static", "use"}
_RUST_TYPE_HEADER_FORBIDDEN = {"pub", "fn", "mod", "struct", "enum", "union", "trait", "impl", "static", "use"}


def _scan_to_rust_semicolon(
    tts: list[_RustToken | _RustGroup],
    start: int,
    forbidden: set[str],
) -> int | None:
    n = len(tts)
    j = start
    while j < n:
        tt = tts[j]
        if _is_rust_punct(tt, ";"):
            return j + 1
        if _is_rust_punct(tt, "#"):
            return None
        if isinstance(tt, _RustToken) and tt.kind == "IDENT" and tt.text in forbidden:
            # Why: Rust 1.82+/2024 precise capturing `impl Trait + use<'a>` is valid in type aliases.
            if tt.text == "use" and j + 1 < n and _is_rust_punct(tts[j + 1], "<"):
                j += 1
                continue
            return None
        j += 1
    return None


def _scan_to_rust_body_or_semi(
    tts: list[_RustToken | _RustGroup],
    start: int,
    allow_semi: bool,
    forbidden: set[str],
) -> tuple[int, _RustGroup | None] | None:
    n = len(tts)
    j = start
    angle_depth = 0
    while j < n:
        tt = tts[j]
        if _is_rust_punct(tt, "#"):
            # Why: outer attributes like `fn f<#[allow(unused)] T>()` are valid inside generic parameter lists.
            if angle_depth > 0 and j + 1 < n and _is_rust_group(tts[j + 1], "["):
                j += 2
                continue
            return None
        if _is_rust_punct(tt, "<"):
            angle_depth += 1
            j += 1
            continue
        if _is_rust_punct(tt, ">"):
            prev = tts[j - 1] if j > start else None
            is_arrow = isinstance(prev, _RustToken) and prev.text in ("-", "=")
            if not is_arrow and angle_depth > 0:
                angle_depth -= 1
            j += 1
            continue
        if angle_depth == 0:
            if _is_rust_group(tt, "{"):
                return j + 1, tt  # type: ignore[return-value]
            if allow_semi and _is_rust_punct(tt, ";"):
                return j + 1, None
            if isinstance(tt, _RustToken) and tt.kind == "IDENT" and tt.text in forbidden:
                # Why: allow Rust 2024 `use<...>` precise capturing and `fn(...)` function-pointer types in headers.
                if tt.text == "use" and j + 1 < n and _is_rust_punct(tts[j + 1], "<"):
                    j += 1
                    continue
                if tt.text == "fn" and j + 1 < n and _is_rust_group(tts[j + 1], "("):
                    j += 1
                    continue
                return None
        j += 1
    return None


def _parse_rust_item(
    tts: list[_RustToken | _RustGroup],
    i: int,
) -> tuple[int, str, _RustGroup | None, list[list[_RustToken | _RustGroup]], int, int] | None:
    """Parse one Rust item at module/impl/trait/extern scope starting at `tts[i]`.

    Returns `(next_idx, kind, container_body_or_None, outer_attrs, start_line, end_line)` or `None` on syntax error.
    """
    n = len(tts)
    if i >= n:
        return None

    # Empty item `;`
    if _is_rust_punct(tts[i], ";"):
        return i + 1, "empty", None, [], tts[i].start_line, tts[i].end_line

    # Inner attribute `#![...]`
    if (
        _is_rust_punct(tts[i], "#")
        and i + 2 < n
        and _is_rust_punct(tts[i + 1], "!")
        and _is_rust_group(tts[i + 2], "[")
    ):
        return i + 3, "inner_attr", None, [], tts[i].start_line, tts[i + 2].end_line

    # Collect consecutive outer attributes `#[...]`
    outer_attrs: list[list[_RustToken | _RustGroup]] = []
    start_line = tts[i].start_line
    j = i
    while j < n and _is_rust_punct(tts[j], "#"):
        if j + 1 < n and _is_rust_group(tts[j + 1], "["):
            outer_attrs.append(tts[j + 1].children)  # type: ignore[union-attr]
            j += 2
        else:
            return None

    if j >= n:
        # Dangling outer attribute with no item following it -> fail closed.
        return None

    # Optional visibility `pub` / `pub(...)`
    if _is_rust_ident(tts[j], "pub"):
        j += 1
        if j < n and _is_rust_group(tts[j], "("):
            j += 1
    if j >= n:
        return None

    # Optional `default`
    if _is_rust_ident(tts[j], "default"):
        j += 1
    if j >= n:
        return None

    # Helper for `[const] [async] [unsafe|safe] [extern ["ABI"]] fn ...`
    def _try_fn_from(pos: int) -> tuple[int, str, _RustGroup | None, list[list[_RustToken | _RustGroup]], int, int] | None:
        k = pos
        if k < n and _is_rust_ident(tts[k], "const"):
            k += 1
        if k < n and _is_rust_ident(tts[k], "async"):
            k += 1
        if k < n and (_is_rust_ident(tts[k], "unsafe") or _is_rust_ident(tts[k], "safe")):
            k += 1
        if k < n and _is_rust_ident(tts[k], "extern"):
            k += 1
            if k < n and isinstance(tts[k], _RustToken) and tts[k].kind == "LIT":
                k += 1
        if k < n and _is_rust_ident(tts[k], "fn"):
            if k + 1 >= n or not _is_rust_ident(tts[k + 1]):
                return None
            res = _scan_to_rust_body_or_semi(tts, k + 2, allow_semi=True, forbidden=_RUST_FN_HEADER_FORBIDDEN)
            if res is None:
                return None
            end_idx, _body = res
            return end_idx, "fn", None, outer_attrs, start_line, tts[end_idx - 1].end_line
        return None

    # `use ...;`
    if _is_rust_ident(tts[j], "use"):
        end_idx = _scan_to_rust_semicolon(tts, j + 1, _RUST_USE_FORBIDDEN)
        if end_idx is None:
            return None
        return end_idx, "use", None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `mod <ident> { ... }` or `mod <ident>;`
    if _is_rust_ident(tts[j], "mod"):
        if j + 2 >= n or not _is_rust_ident(tts[j + 1]):
            return None
        if _is_rust_group(tts[j + 2], "{"):
            return j + 3, "mod", tts[j + 2], outer_attrs, start_line, tts[j + 2].end_line  # type: ignore[return-value]
        if _is_rust_punct(tts[j + 2], ";"):
            return j + 3, "mod_decl", None, outer_attrs, start_line, tts[j + 2].end_line
        return None

    # `type ...;`
    if _is_rust_ident(tts[j], "type"):
        if j + 1 >= n or not _is_rust_ident(tts[j + 1]):
            return None
        end_idx = _scan_to_rust_semicolon(tts, j + 2, _RUST_SEMICOLON_FORBIDDEN)
        if end_idx is None:
            return None
        return end_idx, "type", None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `static ...;` (also `unsafe static` / `safe static` handled below)
    if _is_rust_ident(tts[j], "static"):
        end_idx = _scan_to_rust_semicolon(tts, j + 1, _RUST_SEMICOLON_FORBIDDEN)
        if end_idx is None:
            return None
        return end_idx, "static", None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `const fn ...` vs `const ITEM: T = ...;`
    if _is_rust_ident(tts[j], "const"):
        fn_res = _try_fn_from(j)
        if fn_res is not None:
            return fn_res
        end_idx = _scan_to_rust_semicolon(tts, j + 1, _RUST_SEMICOLON_FORBIDDEN)
        if end_idx is None:
            return None
        return end_idx, "const", None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `struct <ident> ... ({...} | ;)`
    if _is_rust_ident(tts[j], "struct"):
        if j + 1 >= n or not _is_rust_ident(tts[j + 1]):
            return None
        res = _scan_to_rust_body_or_semi(tts, j + 2, allow_semi=True, forbidden=_RUST_TYPE_HEADER_FORBIDDEN)
        if res is None:
            return None
        end_idx, _body = res
        return end_idx, "struct", None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `enum <ident> ... { ... }` / `union <ident> ... { ... }`
    if _is_rust_ident(tts[j], "enum") or _is_rust_ident(tts[j], "union"):
        kind = tts[j].text  # type: ignore[union-attr]
        if j + 1 >= n or not _is_rust_ident(tts[j + 1]):
            return None
        res = _scan_to_rust_body_or_semi(tts, j + 2, allow_semi=False, forbidden=_RUST_TYPE_HEADER_FORBIDDEN)
        if res is None:
            return None
        end_idx, _body = res
        return end_idx, kind, None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `[unsafe] [auto] trait <ident> ... ({...} | ;)`
    k = j
    if k < n and _is_rust_ident(tts[k], "unsafe"):
        k += 1
    if k < n and _is_rust_ident(tts[k], "auto"):
        k += 1
    if k < n and _is_rust_ident(tts[k], "trait"):
        if k + 1 >= n or not _is_rust_ident(tts[k + 1]):
            return None
        res = _scan_to_rust_body_or_semi(tts, k + 2, allow_semi=True, forbidden=_RUST_TYPE_HEADER_FORBIDDEN)
        if res is None:
            return None
        end_idx, body = res
        return end_idx, "trait", body, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `[unsafe] impl ... { ... }`
    k = j
    if k < n and _is_rust_ident(tts[k], "unsafe"):
        k += 1
    if k < n and _is_rust_ident(tts[k], "impl"):
        res = _scan_to_rust_body_or_semi(tts, k + 1, allow_semi=False, forbidden=_RUST_TYPE_HEADER_FORBIDDEN)
        if res is None:
            return None
        end_idx, body = res
        return end_idx, "impl", body, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `[unsafe|safe] static ...;` (Rust 2024 extern blocks)
    if (_is_rust_ident(tts[j], "unsafe") or _is_rust_ident(tts[j], "safe")) and j + 1 < n and _is_rust_ident(tts[j + 1], "static"):
        end_idx = _scan_to_rust_semicolon(tts, j + 2, _RUST_SEMICOLON_FORBIDDEN)
        if end_idx is None:
            return None
        return end_idx, "static", None, outer_attrs, start_line, tts[end_idx - 1].end_line

    # `extern crate ...;` or `[unsafe] extern ["ABI"] { ... }`
    k = j
    if k < n and _is_rust_ident(tts[k], "unsafe"):
        k += 1
    if k < n and _is_rust_ident(tts[k], "extern"):
        if k == j and k + 1 < n and _is_rust_ident(tts[k + 1], "crate"):
            end_idx = _scan_to_rust_semicolon(tts, k + 2, _RUST_SEMICOLON_FORBIDDEN)
            if end_idx is None:
                return None
            return end_idx, "extern_crate", None, outer_attrs, start_line, tts[end_idx - 1].end_line
        k2 = k + 1
        if k2 < n and isinstance(tts[k2], _RustToken) and tts[k2].kind == "LIT":
            k2 += 1
        if k2 < n and _is_rust_group(tts[k2], "{"):
            return k2 + 1, "extern_block", tts[k2], outer_attrs, start_line, tts[k2].end_line  # type: ignore[return-value]

    # `[async] [unsafe|safe] [extern ["ABI"]] fn ...`
    fn_res = _try_fn_from(j)
    if fn_res is not None:
        return fn_res

    # `macro_rules! <ident> ({...} | (...); | [...];)` or macro invocation `<path>! ({...} | (...); | [...];)`
    parsed_path = _parse_rust_path(tts, j)
    if parsed_path is not None:
        path_name, k = parsed_path
        if k < n and _is_rust_punct(tts[k], "!"):
            k += 1
            if path_name == "macro_rules" and k < n and _is_rust_ident(tts[k]):
                k += 1
            if k < n and isinstance(tts[k], _RustGroup):
                grp = tts[k]
                if grp.open_ch == "{":
                    return k + 1, "macro", None, outer_attrs, start_line, grp.end_line
                if grp.open_ch in ("(", "[") and k + 1 < n and _is_rust_punct(tts[k + 1], ";"):
                    return k + 2, "macro", None, outer_attrs, start_line, tts[k + 1].end_line

    return None


def _record_rust_tt_prod(
    tt: _RustToken | _RustGroup,
    prod_tokens: list[tuple[str, str]],
    non_test_code_lines: set[int],
) -> None:
    """Iteratively record all tokens and line numbers of `tt` into the production stream (zero recursion)."""
    work: list[tuple[str, object]] = [("tt", tt)]
    while work:
        tag, obj = work.pop()
        if tag == "close":
            close_ch, end_line = obj  # type: ignore[misc]
            prod_tokens.append(("CLOSE", close_ch))
            non_test_code_lines.add(end_line)
            continue
        if isinstance(obj, _RustToken):
            prod_tokens.append((obj.kind, obj.text))
            non_test_code_lines.update(range(obj.start_line, obj.end_line + 1))
            continue
        grp = obj
        assert isinstance(grp, _RustGroup)
        prod_tokens.append(("OPEN", grp.open_ch))
        non_test_code_lines.add(grp.start_line)
        work.append(("close", (grp.close_ch, grp.end_line)))
        for child in reversed(grp.children):
            work.append(("tt", child))


def _walk_rust_mod_items(
    tts: list[_RustToken | _RustGroup],
    raw_cfg_test_lines: set[int],
    test_attr_lines: set[int],
    non_test_code_lines: set[int],
    prod_tokens: list[tuple[str, str]],
) -> bool:
    """Iteratively walk module/impl/trait/extern items (zero recursion, depth-bounded)."""
    frames: list[tuple[list[_RustToken | _RustGroup], int, _RustGroup | None]] = [(tts, 0, None)]
    while frames:
        cur_tts, i, closing_grp = frames.pop()
        n = len(cur_tts)
        while i < n:
            parsed = _parse_rust_item(cur_tts, i)
            if parsed is None:
                return False
            next_idx, _kind, container_body, outer_attrs, start_line, end_line = parsed
            is_cfg_test = any(_is_cfg_test_attr(a) for a in outer_attrs)
            if is_cfg_test:
                item_lines = range(start_line, end_line + 1)
                raw_cfg_test_lines.update(item_lines)
                test_attr_lines.update(item_lines)
                i = next_idx
                continue

            if any(_is_test_attr(a) for a in outer_attrs):
                test_attr_lines.update(range(start_line, end_line + 1))

            if container_body is not None:
                if len(frames) >= _RUST_MAX_NESTING_DEPTH:
                    return False
                for k in range(i, next_idx - 1):
                    _record_rust_tt_prod(cur_tts[k], prod_tokens, non_test_code_lines)
                prod_tokens.append(("OPEN", container_body.open_ch))
                non_test_code_lines.add(container_body.start_line)
                # Push continuation of current scope, then child scope to run next.
                frames.append((cur_tts, next_idx, closing_grp))
                frames.append((container_body.children, 0, container_body))
                closing_grp = None
                break
            for k in range(i, next_idx):
                _record_rust_tt_prod(cur_tts[k], prod_tokens, non_test_code_lines)
            i = next_idx
        else:
            if closing_grp is not None:
                prod_tokens.append(("CLOSE", closing_grp.close_ch))
                non_test_code_lines.add(closing_grp.end_line)
    return True


def parse_rust_cfg_test_info(source: str) -> RustCfgTestInfo | None:
    """Parse Rust source into exact pure `#[cfg(test)]` line numbers and production token stream.

    Returns `None` on any lexical/delimiter/item parse error (strictly fail-closed).
    """
    tts = _tokenize_rust(source)
    if tts is None:
        return None
    raw_cfg_test_lines: set[int] = set()
    test_attr_lines: set[int] = set()
    non_test_code_lines: set[int] = set()
    prod_tokens: list[tuple[str, str]] = []
    if not _walk_rust_mod_items(tts, raw_cfg_test_lines, test_attr_lines, non_test_code_lines, prod_tokens):
        return None
    # Why: exclude any line that shares tokens with production code (e.g. `pub fn prod() {} #[cfg(test)] use foo;`).
    pure_cfg_test_lines = raw_cfg_test_lines - non_test_code_lines
    return RustCfgTestInfo(pure_cfg_test_lines, test_attr_lines, non_test_code_lines, tuple(prod_tokens))


def _diff_lines_within_cfg_test(
    diff_lines: list[tuple[int, str]],
    cfg_test_lines: set[int],
    non_test_code_lines: set[int],
) -> tuple[bool, bool]:
    """Verify every diff line lies inside `cfg_test_lines` (allowing contiguous non-prod blank separator lines)."""
    if not diff_lines:
        return True, False
    cfg_hits: set[int] = set()
    blank_candidates: set[int] = set()
    for ln, body in diff_lines:
        if ln in cfg_test_lines:
            cfg_hits.add(ln)
        elif body.strip() == "" and ln not in non_test_code_lines:
            blank_candidates.add(ln)
        else:
            return False, False
    if blank_candidates:
        if not cfg_hits:
            return False, False
        connected = set(cfg_hits)
        frontier = list(cfg_hits)
        while frontier:
            cur = frontier.pop()
            for nb in (cur - 1, cur + 1):
                if nb in blank_candidates and nb not in connected:
                    connected.add(nb)
                    frontier.append(nb)
        if not blank_candidates.issubset(connected):
            return False, False
    return True, bool(cfg_hits)


def is_pure_rust_cfg_test_diff(
    old_source: str,
    new_source: str,
    removed_lines: list[tuple[int, str]],
    added_lines: list[tuple[int, str]],
    old_info: RustCfgTestInfo | None = None,
    new_info: RustCfgTestInfo | None = None,
) -> bool:
    """Return True iff 100% of diff hunks lie inside `#[cfg(test)]` items and production tokens are unchanged."""
    if not removed_lines and not added_lines:
        return False
    if old_info is None:
        old_info = parse_rust_cfg_test_info(old_source)
    if new_info is None:
        new_info = parse_rust_cfg_test_info(new_source)
    if old_info is None or new_info is None:
        return False
    # Why: blocks escape attacks like deleting `#[cfg(test)]`, moving `}` up, or adding `#[cfg(test)]` above prod code.
    if old_info.prod_tokens != new_info.prod_tokens:
        return False
    old_ok, old_hit = _diff_lines_within_cfg_test(
        removed_lines, old_info.cfg_test_lines, old_info.non_test_code_lines
    )
    new_ok, new_hit = _diff_lines_within_cfg_test(
        added_lines, new_info.cfg_test_lines, new_info.non_test_code_lines
    )
    return old_ok and new_ok and (old_hit or new_hit)


def _strip_rust_line_for_fallback(
    line: str,
    block_comment_depth: int,
    in_str: bool,
    rust_raw_hashes: int | None,
) -> tuple[str, int, bool, int | None]:
    """Strip Rust comments and string/char contents (preserving `""` placeholders) for negative-only fallback."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if rust_raw_hashes is not None:
            if ch == '"':
                end_close = i + 1 + rust_raw_hashes
                if end_close <= n and line[i + 1 : end_close] == "#" * rust_raw_hashes:
                    rust_raw_hashes = None
                    i = end_close
                    continue
            i += 1
            continue
        if block_comment_depth > 0:
            if ch == "/" and nxt == "*":
                block_comment_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_comment_depth -= 1
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            block_comment_depth = 1
            i += 2
            continue
        raw_open = _match_rust_raw_open(line, i)
        if raw_open is not None:
            i, rust_raw_hashes = raw_open
            out.append('""')
            continue
        if ch == '"' or (
            ch in ("b", "c")
            and nxt == '"'
            and not (i > 0 and (line[i - 1].isalnum() or line[i - 1] == "_"))
        ):
            in_str = True
            i += 2 if ch in ("b", "c") else 1
            out.append('""')
            continue
        if ch == "'" or (ch == "b" and nxt == "'"):
            char_end = _match_rust_char_literal(line, i)
            if char_end is not None:
                i = char_end
                continue
        out.append(ch)
        i += 1
    return "".join(out), block_comment_depth, in_str, rust_raw_hashes


def _line_has_rust_test_attr(code_line: str) -> bool:
    """Check if a comment/string-stripped Rust line carries an outer test-only `#[cfg(...)]` or `#[test]` attr."""
    pos = 0
    n = len(code_line)
    while pos < n:
        idx = code_line.find("#[", pos)
        if idx < 0:
            break
        depth = 0
        j = idx + 1
        while j < n:
            if code_line[j] == "[":
                depth += 1
            elif code_line[j] == "]":
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        if depth == 0:
            attr_tts = _tokenize_rust(code_line[idx + 2 : j - 1])
            if attr_tts is not None and (_is_cfg_test_attr(attr_tts) or _is_test_attr(attr_tts)):
                return True
        pos = idx + 2
    return False


def _rust_fallback_test_lines(source: str) -> set[int]:
    """Resilient fail-closed line locator for Rust test blocks used EXCLUSIVELY for negative enforcement.

    Never grants positive test credit; ensures deleted assertions and added tautologies inside
    `#[cfg(test)]` / `#[test]` blocks are still caught even if the file fails strict item parsing.
    """
    test_lines: set[int] = set()
    # Tier 1: if delimiters/strings/comments tokenize cleanly, scan token trees iteratively for test attrs.
    tts = _tokenize_rust(source)
    if tts is not None:
        work: list[list[_RustToken | _RustGroup]] = [tts]
        while work:
            seq = work.pop()
            i = 0
            n = len(seq)
            while i < n:
                if _is_rust_punct(seq[i], "#") and i + 1 < n and _is_rust_group(seq[i + 1], "["):
                    start_line = seq[i].start_line
                    has_test = False
                    j = i
                    while j < n and _is_rust_punct(seq[j], "#") and j + 1 < n and _is_rust_group(seq[j + 1], "["):
                        attr_ch = seq[j + 1].children  # type: ignore[union-attr]
                        if _is_cfg_test_attr(attr_ch) or _is_test_attr(attr_ch):
                            has_test = True
                        j += 2
                    if has_test:
                        k = j
                        end_line = seq[j - 1].end_line
                        angle_depth = 0
                        while k < n:
                            tt = seq[k]
                            if _is_rust_punct(tt, "<"):
                                angle_depth += 1
                            elif _is_rust_punct(tt, ">"):
                                prev = seq[k - 1] if k > j else None
                                is_arrow = isinstance(prev, _RustToken) and prev.text in ("-", "=")
                                if not is_arrow and angle_depth > 0:
                                    angle_depth -= 1
                            elif angle_depth == 0 and _is_rust_group(tt, "{"):
                                end_line = tt.end_line
                                k += 1
                                break
                            elif angle_depth == 0 and _is_rust_punct(tt, ";"):
                                end_line = tt.end_line
                                k += 1
                                break
                            end_line = tt.end_line
                            k += 1
                        test_lines.update(range(start_line, end_line + 1))
                        i = k
                        continue
                    i = j
                    continue
                if isinstance(seq[i], _RustGroup) and seq[i].open_ch == "{":
                    work.append(seq[i].children)  # type: ignore[arg-type]
                i += 1
        return test_lines

    # Tier 2: line-based comment/string/raw-string fallback when tokenization fails (e.g. unbalanced braces).
    src = source[1:] if source.startswith("\ufeff") else source
    block_comment_depth = 0
    in_str = False
    rust_raw_hashes: int | None = None
    pending_attr = False
    in_block = False
    depth = 0
    for lineno, raw in enumerate(_split_lf_lines(src), start=1):
        code, block_comment_depth, in_str, rust_raw_hashes = _strip_rust_line_for_fallback(
            raw, block_comment_depth, in_str, rust_raw_hashes
        )
        stripped = code.strip()
        if not in_block and not pending_attr:
            if "#[" in code and _line_has_rust_test_attr(code):
                pending_attr = True
                test_lines.add(lineno)
                opens = code.count("{")
                closes = code.count("}")
                if opens > 0:
                    depth = opens - closes
                    pending_attr = False
                    in_block = depth > 0
                elif ";" in code:
                    pending_attr = False
            continue
        if pending_attr:
            test_lines.add(lineno)
            opens = code.count("{")
            closes = code.count("}")
            if opens > 0:
                depth = opens - closes
                pending_attr = False
                in_block = depth > 0
            elif ";" in code and not stripped.startswith("#["):
                pending_attr = False
            continue
        test_lines.add(lineno)
        depth += code.count("{") - code.count("}")
        if depth <= 0:
            in_block = False
            depth = 0
    return test_lines


def rust_test_line_numbers(source: str) -> set[int]:
    """Return 1-indexed line numbers belonging to strictly test-only `#[cfg(test)]` or `#[test]` items."""
    info = parse_rust_cfg_test_info(source)
    if info is None:
        return set()
    return set(info.test_attr_lines)


def _parse_diff_lines(diff_text: str) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Parse `git show --unified=0` output into (removed, added) `(lineno, body)` lists."""
    removed: list[tuple[int, str]] = []
    added: list[tuple[int, str]] = []
    old_ln = 0
    new_ln = 0
    in_hunk = False
    for dln in _split_lf_lines(diff_text):
        m = HUNK_RE.match(dln)
        if m:
            old_ln = int(m.group(1))
            new_ln = int(m.group(2))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if dln.startswith("---") or dln.startswith("+++"):
            continue
        if dln.startswith("-"):
            removed.append((old_ln, dln[1:]))
            old_ln += 1
        elif dln.startswith("+"):
            added.append((new_ln, dln[1:]))
            new_ln += 1
        elif dln.startswith(" "):
            old_ln += 1
            new_ln += 1
    return removed, added


def _is_comment_line(body: str) -> bool:
    s = body.lstrip()
    return s.startswith(("#", "//", "/*", "*")) and not s.startswith("#[")


class _ScanState:
    __slots__ = ("in_block", "in_triple", "in_template", "tpl_depths", "rust_raw_hashes", "in_go_raw")

    def __init__(self) -> None:
        self.in_block = False
        self.in_triple = ""
        self.in_template = False
        self.tpl_depths: list[int] = []
        self.rust_raw_hashes: int | None = None
        self.in_go_raw = False


def _prev_allows_regex(out: list[str], ext: str = ".js", nxt: str = "") -> bool:
    j = len(out) - 1
    while j >= 0 and out[j].isspace():
        j -= 1
    if j < 0:
        return True
    ch = out[j]
    # Why: postfix `++`/`--` before `/` is division, not a regex literal.
    if ch in "+-" and j >= 1 and out[j - 1] == ch:
        return False
    # Why: JSX/TSX self-closing `<Tag prop={expr} />` has `}` before `/>`, not a regex literal.
    if ext in (".tsx", ".jsx") and ch == "}" and nxt == ">":
        return False
    # Why: exclude `<` and bare `>` so JSX/TSX closing tags like `</div>` never open a fake regex span; allow `=> /re/`.
    if ch in "(,=:[!&|?{};~^+-*%":
        return True
    if ch == ">" and j >= 1 and out[j - 1] == "=":
        return True
    if ch.isalnum() or ch in "_$":
        k = j
        while k >= 0 and (out[k].isalnum() or out[k] in "_$"):
            k -= 1
        word = "".join(out[k + 1 : j + 1])
        if word in _REGEX_PREV_WORDS:
            # Why: property access like `obj.in / 2` or `obj?.return / 2` is division, not a keyword before regex.
            p = k
            while p >= 0 and out[p].isspace():
                p -= 1
            if p >= 0 and out[p] == ".":
                return False
            return True
    return False


def _scan_line_code(
    line: str,
    ext: str,
    state: _ScanState | None = None,
) -> tuple[str, list[tuple[int, int]]]:
    """Strip comments while preserving string/regex spans so assertions inside strings or comments are ignored."""
    if state is None:
        state = _ScanState()
    out: list[str] = []
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(line)

    if ext in C_STYLE_COMMENT_EXTS:
        is_js = ext in JS_STRING_EXTS
        is_rs = ext == ".rs"
        is_go = ext == ".go"
        quotes = ('"', "'") if is_js else ('"',)
        tpl_span_start: int | None = 0 if (is_js and state.in_template) else None
        raw_span_start: int | None = 0 if (is_rs and state.rust_raw_hashes is not None) else None
        go_raw_start: int | None = 0 if (is_go and state.in_go_raw) else None

        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if is_rs and state.rust_raw_hashes is not None:
                if ch == '"':
                    end_close = i + 1 + state.rust_raw_hashes
                    if end_close <= n and line[i + 1 : end_close] == "#" * state.rust_raw_hashes:
                        out.extend(line[i:end_close])
                        if raw_span_start is not None:
                            spans.append((raw_span_start, len(out)))
                            raw_span_start = None
                        state.rust_raw_hashes = None
                        i = end_close
                        continue
                out.append(ch)
                i += 1
                continue
            if is_go and state.in_go_raw:
                out.append(ch)
                if ch == "`":
                    state.in_go_raw = False
                    if go_raw_start is not None:
                        spans.append((go_raw_start, len(out)))
                        go_raw_start = None
                i += 1
                continue
            if is_js and state.in_template:
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(nxt)
                    i += 2
                    continue
                if ch == "`":
                    state.in_template = False
                    if tpl_span_start is not None:
                        spans.append((tpl_span_start, len(out)))
                        tpl_span_start = None
                    i += 1
                    continue
                if ch == "$" and nxt == "{":
                    out.append(nxt)
                    state.in_template = False
                    if tpl_span_start is not None:
                        spans.append((tpl_span_start, len(out)))
                        tpl_span_start = None
                    state.tpl_depths.append(0)
                    i += 2
                    continue
                i += 1
                continue
            if state.in_block:
                if ch == "*" and nxt == "/":
                    state.in_block = False
                    out.append(" ")
                    i += 2
                else:
                    i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                state.in_block = True
                out.append(" ")
                i += 2
                continue
            if is_rs:
                raw_open = _match_rust_raw_open(line, i)
                if raw_open is not None:
                    end_idx, hashes = raw_open
                    raw_span_start = len(out)
                    out.extend(line[i:end_idx])
                    state.rust_raw_hashes = hashes
                    i = end_idx
                    continue
            if is_go and ch == "`":
                go_raw_start = len(out)
                out.append(ch)
                state.in_go_raw = True
                i += 1
                continue
            if is_js and ch == "`":
                tpl_span_start = len(out)
                out.append(ch)
                state.in_template = True
                i += 1
                continue
            if is_js and state.tpl_depths:
                if ch == "{":
                    state.tpl_depths[-1] += 1
                    out.append(ch)
                    i += 1
                    continue
                if ch == "}":
                    if state.tpl_depths[-1] == 0:
                        state.tpl_depths.pop()
                        tpl_span_start = len(out)
                        out.append(ch)
                        state.in_template = True
                    else:
                        state.tpl_depths[-1] -= 1
                        out.append(ch)
                    i += 1
                    continue
            if is_js and ch == "/" and _prev_allows_regex(out, ext, nxt):
                # Why: consume JS/TS regex literals (e.g. /['"]/) so quotes inside them do not swallow trailing code.
                j = i + 1
                in_cc = False
                closed = False
                while j < n:
                    rc = line[j]
                    if rc == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if rc == "[":
                        in_cc = True
                    elif rc == "]" and in_cc:
                        in_cc = False
                    elif rc == "/" and not in_cc:
                        closed = True
                        j += 1
                        break
                    j += 1
                if closed:
                    start = len(out)
                    out.extend(line[i:j])
                    spans.append((start, len(out)))
                    i = j
                    continue
            if ch in quotes:
                q = ch
                start = len(out)
                out.append(ch)
                i += 1
                while i < n:
                    c2 = line[i]
                    out.append(c2)
                    if c2 == "\\":
                        if i + 1 < n:
                            out.append(line[i + 1])
                            i += 2
                            continue
                    if c2 == q:
                        i += 1
                        break
                    i += 1
                spans.append((start, len(out)))
                continue
            if not is_js and ch == "'":
                if i + 2 < n and line[i + 2] == "'" and nxt != "\\":
                    start = len(out)
                    out.extend(line[i : i + 3])
                    spans.append((start, len(out)))
                    i += 3
                    continue
                if i + 3 < n and nxt == "\\" and line[i + 3] == "'":
                    start = len(out)
                    out.extend(line[i : i + 4])
                    spans.append((start, len(out)))
                    i += 4
                    continue
            out.append(ch)
            i += 1
        if is_js and state.in_template and tpl_span_start is not None:
            spans.append((tpl_span_start, len(out)))
        if is_rs and state.rust_raw_hashes is not None and raw_span_start is not None:
            spans.append((raw_span_start, len(out)))
        if is_go and state.in_go_raw and go_raw_start is not None:
            spans.append((go_raw_start, len(out)))
        return "".join(out), spans

    is_py = ext == ".py"
    if is_py and state.in_triple:
        start = 0
        while i < n:
            if line[i] == "\\" and i + 1 < n:
                out.extend(line[i : i + 2])
                i += 2
                continue
            if line[i : i + 3] == state.in_triple:
                out.extend(state.in_triple)
                i += 3
                spans.append((start, len(out)))
                state.in_triple = ""
                break
            out.append(line[i])
            i += 1
        if state.in_triple:
            spans.append((start, len(out)))
            return "".join(out), spans

    while i < n:
        ch = line[i]
        if ch == "#" and (is_py or i == 0 or line[i - 1].isspace()):
            break
        if ch in ('"', "'"):
            if is_py and line[i : i + 3] in ('"""', "'''"):
                tq = line[i : i + 3]
                start = len(out)
                out.extend(tq)
                i += 3
                closed = False
                while i < n:
                    if line[i] == "\\" and i + 1 < n:
                        out.extend(line[i : i + 2])
                        i += 2
                        continue
                    if line[i : i + 3] == tq:
                        out.extend(tq)
                        i += 3
                        closed = True
                        break
                    out.append(line[i])
                    i += 1
                spans.append((start, len(out)))
                if not closed:
                    state.in_triple = tq
                continue
            q = ch
            start = len(out)
            out.append(q)
            i += 1
            while i < n:
                if line[i] == "\\" and i + 1 < n:
                    out.extend(line[i : i + 2])
                    i += 2
                    continue
                out.append(line[i])
                if line[i] == q:
                    i += 1
                    break
                i += 1
            spans.append((start, len(out)))
            continue
        out.append(ch)
        i += 1
    return "".join(out), spans


def _parse_code_lines(source: str, rel_path: str) -> dict[int, tuple[str, list[tuple[int, int]]]]:
    """Return 1-indexed `(comment_stripped_line, string_or_regex_spans)` across a full file."""
    ext = pathlib.PurePosixPath(rel_path.replace("\\", "/")).suffix.lower()
    src = source[1:] if source.startswith("\ufeff") else source
    parsed: dict[int, tuple[str, list[tuple[int, int]]]] = {}
    state = _ScanState()
    for lineno, raw in enumerate(_split_lf_lines(src), start=1):
        parsed[lineno] = _scan_line_code(raw, ext, state)
    return parsed


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(a <= pos < b for a, b in spans)


def _match_token(m: re.Match[str]) -> tuple[int, str]:
    for key, val in m.groupdict().items():
        if key.startswith("tok_") and val is not None:
            return m.start(key), key
    return m.start(), ""


def _tautology_kind_allowed(kind: str, ext: str) -> bool:
    if kind == "tok_py_taut":
        return ext in (".py", "")
    if kind == "tok_rs_taut":
        return ext == ".rs"
    if kind in ("tok_nok", "tok_neq", "tok_ndeq", "tok_nif", "tok_ndt"):
        return ext in JS_STRING_EXTS
    return True


def _assertion_kind_allowed(kind: str, ext: str) -> bool:
    if kind in ("tok_py", "tok_ut", "tok_fail"):
        return ext in (".py", "")
    if kind == "tok_node":
        return ext in JS_STRING_EXTS
    if kind == "tok_call":
        return ext in JS_STRING_EXTS or ext in (".py", ".c", ".cpp", "")
    if kind == "tok_rs":
        return ext == ".rs"
    if kind == "tok_exp":
        return ext in JS_STRING_EXTS or ext == ".rs"
    return True


def _line_has_tautology(code: str, spans: list[tuple[int, int]], ext: str) -> bool:
    if not code.strip():
        return False
    for m in TAUTOLOGY_ASSERT_RE.finditer(code):
        pos, kind = _match_token(m)
        if _tautology_kind_allowed(kind, ext) and not _in_spans(pos, spans):
            return True
    return False


def _line_has_assertion(code: str, spans: list[tuple[int, int]], ext: str) -> bool:
    if not code.strip():
        return False
    for m in ASSERT_RE.finditer(code):
        pos, kind = _match_token(m)
        if not _assertion_kind_allowed(kind, ext):
            continue
        # Why: `SELFTEST_FAIL` lives inside print/eprintln string literals by convention.
        if kind == "tok_sf" or not _in_spans(pos, spans):
            return True
    return False


def _fallback_scan(body: str, rel_path: str) -> tuple[str, list[tuple[int, int]]]:
    if _is_comment_line(body):
        return "", []
    ext = pathlib.PurePosixPath(rel_path.replace("\\", "/")).suffix.lower()
    return _scan_line_code(body, ext)


def _extract_ratchet_skip(commit_body: str) -> str | None:
    m = RATCHET_SKIP_RE.search(commit_body)
    return m.group(1).strip() if m else None


def _is_ascii_letter_or_cjk(ch: str) -> bool:
    code = ord(ch)
    return (
        (0x41 <= code <= 0x5A)
        or (0x61 <= code <= 0x7A)
        or (0x3400 <= code <= 0x4DBF)
        or (0x4E00 <= code <= 0x9FFF)
        or (0xF900 <= code <= 0xFAFF)
        or (0x20000 <= code <= 0x2A6DF)
    )


def extract_final_trailer_values(commit_body: str, key: str) -> list[str]:
    """Extract values for `key` strictly from the final git trailer paragraph.

    Never matches the subject line (requires a preceding blank line) or mid-body
    prose paragraphs; every line in the final paragraph must be a valid RFC822-
    style trailer (`Key: value`), continuation (`  ...`), or git cherry-pick note.
    """
    lines = (commit_body or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return []
    start = len(lines)
    while start > 0 and lines[start - 1].strip():
        start -= 1
    # Must be separated from the subject line by at least one blank line.
    if start == 0:
        return []
    para = lines[start:]

    parsed: list[tuple[str, str]] = []
    for idx, ln in enumerate(para):
        m = _TRAILER_KEY_RE.match(ln)
        if m:
            parsed.append((m.group(1), m.group(2).strip()))
            continue
        if _CHERRY_PICK_TRAILER_RE.match(ln.strip()):
            continue
        if idx > 0 and parsed and ln[:1] in (" ", "\t") and ln.strip():
            prev_k, prev_v = parsed[-1]
            parsed[-1] = (prev_k, f"{prev_v} {ln.strip()}".strip())
            continue
        # Non-trailer prose inside the final paragraph => not a git trailer block.
        return []

    if not parsed:
        return []
    return [val for k, val in parsed if k == key]


def validate_test_retire_reason(
    raw_reason: str,
    *,
    min_non_ws: int = MIN_TEST_RETIRE_NON_WS,
    min_letters: int = MIN_TEST_RETIRE_LETTERS,
    min_unique: int = MIN_TEST_RETIRE_UNIQUE,
) -> tuple[bool, str]:
    """Validate a `Test-Retire:` final-paragraph trailer reason fail-closed.

    Requires `>= 20` non-whitespace chars, `>= 12` ASCII letters or CJK chars,
    `>= 6` unique chars, and rejects template placeholders (`<...>`, `TODO`,
    `TBD`, `WIP`, `FIXME`, `placeholder`, `example`, `skip`, `none`, etc.) and
    low-diversity/boilerplate bypass text.
    """
    reason = (raw_reason or "").strip()
    if not reason:
        return False, "empty"
    if _TEMPLATE_PLACEHOLDER_RE.search(reason):
        return False, "template_placeholder"
    compact = "".join(reason.split())
    if len(compact) < min_non_ws:
        return False, f"too_short({len(compact)}<{min_non_ws}_non_ws)"
    letter_count = sum(1 for ch in compact if _is_ascii_letter_or_cjk(ch))
    if letter_count < min_letters:
        return False, f"too_few_letters({letter_count}<{min_letters})"
    if len(set(compact.lower())) < min_unique:
        return False, f"low_entropy(<{min_unique}_unique)"
    words = [re.sub(r"^[^\w]+|[^\w]+$", "", w.lower()) for w in reason.split()]
    non_empty_words = [w for w in words if w]
    if len(non_empty_words) >= 2 and len(set(non_empty_words)) == 1:
        return False, "repeated_tokens"
    if len(non_empty_words) >= 4:
        uniq_words = len(set(non_empty_words))
        if uniq_words <= 2 or (uniq_words / len(non_empty_words)) < 0.45:
            return False, "low_word_diversity"
    norm_alnum = re.sub(r"[^a-z0-9]+", "", reason.lower())
    if norm_alnum in _TEST_RETIRE_BOILERPLATE_EXACT:
        return False, "boilerplate"
    if _TEST_RETIRE_BOILERPLATE_PREFIX_RE.search(reason):
        return False, "boilerplate_prefix"
    if _TEST_RETIRE_PLACEHOLDER_WORD_RE.search(reason):
        return False, "placeholder_keyword"
    if _TEST_RETIRE_BOILERPLATE_PHRASE_RE.search(reason):
        return False, "boilerplate_phrase"
    if _TEST_RETIRE_BYPASS_RE.search(reason):
        return False, "boilerplate_bypass"
    return True, "ok"


def _parse_name_status_z(raw: str) -> list[tuple[str, str | None, str]]:
    """Parse NUL-delimited `git diff-tree --name-status -z` output."""
    tokens = raw.split("\0")
    out: list[tuple[str, str | None, str]] = []
    i = 0
    n = len(tokens)
    while i < n:
        st = tokens[i]
        if not st:
            i += 1
            continue
        if st[0] in ("R", "C"):
            if i + 2 >= n:
                break
            out.append((st, tokens[i + 1], tokens[i + 2]))
            i += 3
        else:
            if i + 1 >= n:
                break
            out.append((st, None, tokens[i + 1]))
            i += 2
    return out


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=15,
    )


_OID_RE = re.compile(r"^[0-9a-f]{40,64}$")


def _git_show_raw_blob(repo: pathlib.Path, spec: str) -> bytes | None:
    if "\x00" in spec:
        return None
    r = subprocess.run(
        ["git", "-C", str(repo), "show", spec],
        capture_output=True,
        timeout=15,
    )
    return r.stdout if r.returncode == 0 else None


def _git_cat_files_batch(repo: pathlib.Path, specs: list[str]) -> dict[str, bytes | None]:
    """Read multiple git blobs in one `git cat-file --batch` subprocess (fail-closed fallback)."""
    unique = list(dict.fromkeys(specs))
    if not unique:
        return {}
    batch_specs: list[str] = []
    single_specs: list[str] = []
    for spec in unique:
        # Exclude specs containing CR/LF/NUL from line-delimited `--batch` stdin so they cannot desync sibling specs.
        if "\n" in spec or "\r" in spec or "\x00" in spec:
            single_specs.append(spec)
        else:
            batch_specs.append(spec)

    out: dict[str, bytes | None] = {}
    for spec in single_specs:
        out[spec] = _git_show_raw_blob(repo, spec)

    if not batch_specs:
        return out

    payload = ("\n".join(batch_specs) + "\n").encode("utf-8")
    r = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        input=payload,
        capture_output=True,
        timeout=15,
    )
    if r.returncode != 0:
        for spec in batch_specs:
            out[spec] = _git_show_raw_blob(repo, spec)
        return out

    buf = r.stdout
    pos = 0
    n = len(buf)
    desynced_from: int | None = None
    for idx, spec in enumerate(batch_specs):
        nl = buf.find(b"\n", pos)
        if nl == -1:
            desynced_from = idx
            break
        header = buf[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        if header.endswith(" missing") or header.endswith(" ambiguous"):
            out[spec] = None
            continue
        parts = header.split()
        if len(parts) != 3 or not parts[2].isdigit():
            desynced_from = idx
            break
        size = int(parts[2])
        if pos + size >= n or buf[pos + size : pos + size + 1] != b"\n":
            desynced_from = idx
            break
        if parts[1] == "blob":
            out[spec] = buf[pos : pos + size]
        else:
            out[spec] = None
        pos += size + 1

    if desynced_from is not None:
        for spec in batch_specs[desynced_from:]:
            out[spec] = _git_show_raw_blob(repo, spec)
    return out


def _decode_blob_strict_utf8(raw: bytes | None) -> tuple[bool, str]:
    if raw is None or b"\x00" in raw:
        return False, ""
    try:
        return True, raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, ""


def _git_show_text_strict(repo: pathlib.Path, rev_path: str) -> tuple[bool, str]:
    """Read a git blob as strict UTF-8 text; fail closed on non-zero exit, NUL bytes, or invalid UTF-8."""
    return _decode_blob_strict_utf8(_git_show_raw_blob(repo, rev_path))


def _parse_git_log_records(
    raw: str,
    nonce: str,
) -> tuple[bool, list[tuple[str, str, str, list[tuple[str, str | None, str]]]], str]:
    """Strictly parse `git log -M --name-status -z --pretty=tformat:%x00<nonce>%x00%H%x00%P%x00%B%x00`."""
    if not raw:
        return True, [], ""
    marker = f"\x00{nonce}\x00"
    recs = raw.split(marker)
    if recs[0] != "":
        return False, [], f"unexpected leading bytes before first record marker: {recs[0][:60]!r}"
    commits: list[tuple[str, str, str, list[tuple[str, str | None, str]]]] = []
    for idx, rec in enumerate(recs[1:], start=1):
        parts = rec.split("\x00", 3)
        if len(parts) != 4:
            return False, [], f"record {idx}: expected 4 NUL-separated fields, got {len(parts)}"
        sha_s, parents_s, body_s, rest = parts
        if not _OID_RE.fullmatch(sha_s):
            return False, [], f"record {idx}: invalid commit OID {sha_s!r}"
        parent_tokens = parents_s.split(" ") if parents_s else []
        if any(not _OID_RE.fullmatch(tok) for tok in parent_tokens):
            return False, [], f"record {idx}: invalid parent OIDs {parents_s!r}"
        if rest == "\x00":
            diff_section = ""
        elif rest.startswith("\x00\n") and rest.endswith("\x00"):
            diff_section = rest[2:]
        else:
            return False, [], f"record {idx}: unexpected name-status separator {rest[:32]!r}"
        # Match `git diff-tree <sha>` (without `--root`/`-m`): only single-parent commits have diff rows.
        rows = _parse_name_status_z(diff_section) if len(parent_tokens) == 1 and diff_section else []
        commits.append((sha_s, parents_s, body_s, rows))
    return True, commits, ""


def evaluate_range(
    repo: pathlib.Path,
    base: str,
    head: str,
    allow_no_tests: bool = False,
) -> dict:
    # Why: fetch SHA, parent SHAs (%P), full body (%B), and per-commit `-M --name-status -z`
    # rows in a single `git log` call framed with a per-invocation 128-bit nonce + NULs so
    # arbitrary control bytes (\x1e/\x1f/\r/\n) in commit messages can never forge or drop records.
    nonce = f"RATCHET_REC_{secrets.token_hex(16)}"
    r_log = git(
        repo,
        "-c",
        "core.quotePath=false",
        "log",
        "--reverse",
        "-M",
        "--name-status",
        "-z",
        f"--pretty=tformat:%x00{nonce}%x00%H%x00%P%x00%B%x00",
        f"{base}..{head}",
    )
    if r_log.returncode != 0:
        return {
            "ok": False,
            "reason": "git_log_failed",
            "detail": (r_log.stderr or r_log.stdout).strip()[:200],
            "violations": ["git_log_failed"],
            "commits": 0,
        }

    parse_ok, commits, parse_err = _parse_git_log_records(r_log.stdout, nonce)
    if not parse_ok:
        return {
            "ok": False,
            "reason": "git_log_parse_failed",
            "detail": parse_err[:200],
            "violations": ["git_log_parse_failed"],
            "commits": 0,
        }

    violations: list[str] = []
    first_standalone_test_idx: int | None = None
    first_impl_idx: int | None = None
    test_files_seen: list[str] = []
    impl_files_seen: list[str] = []
    inline_rust_test_files: list[str] = []
    rust_cfg_test_only_files: list[str] = []
    ratchet_skipped: list[str] = []
    retired_test_files: list[str] = []
    test_retire_trailers: list[dict[str, str]] = []
    rejected_test_retire_trailers: list[dict[str, str]] = []
    untested_impl_commits: list[str] = []
    assertions_removed_total = 0

    # Condition (d) & net-range deletion verification: check push range (merge-base..head)
    # with `-M` so prod-rename spoofs, split-commit test rename-and-weaken, add-then-delete
    # spoofs, delete-then-readd weakening, and unrelated/orphan histories all fail closed.
    # Fast-path: if every commit in `base..head` is single-parent and zero commits deleted/renamed
    # any path, then `merge-base..head` cannot have any `'D'` entries either.
    may_have_range_deletions = any(
        len(parents_s.split()) != 1 or any(st == "D" or st.startswith("R") for st, _, _ in rows)
        for _sha, parents_s, _body, rows in commits
    )
    deleted_prod_files_in_range: list[str] = []
    deleted_test_files_in_range: set[str] = set()
    if commits and may_have_range_deletions:
        r_mb = git(repo, "merge-base", base, head)
        diff_base = r_mb.stdout.strip() if r_mb.returncode == 0 else ""
        if diff_base:
            r_range_status = git(
                repo,
                "-c",
                "core.quotePath=false",
                "diff-tree",
                "--no-commit-id",
                "--name-status",
                "-r",
                "-M",
                "-z",
                diff_base,
                head,
            )
            if r_range_status.returncode == 0:
                range_rows = _parse_name_status_z(r_range_status.stdout)
                deleted_prod_files_in_range = sorted(
                    {p for st, _old_p, p in range_rows if st == "D" and is_impl_file(p)}
                )
                deleted_test_files_in_range = {
                    p for st, _old_p, p in range_rows if st == "D" and is_test_file(p)
                }

    # Pre-fetch all needed blob contents across all commits in one `git cat-file --batch` call.
    blob_specs: list[str] = []
    commit_file_sets: list[tuple[list[str], list[str], set[str], set[str], set[str], bool]] = []
    for sha, parents_str, _commit_body, status_rows in commits:
        files_set: set[str] = set()
        modified_in_place_rs: set[str] = set()
        deleted_in_commit: set[str] = set()
        added_in_commit: set[str] = set()
        for st, old_p, new_p in status_rows:
            if new_p:
                files_set.add(new_p)
            if st.startswith("R") and old_p:
                files_set.add(old_p)
            if st == "M":
                modified_in_place_rs.add(new_p)
            elif st == "D":
                deleted_in_commit.add(new_p)
            elif st == "A":
                added_in_commit.add(new_p)
        files = sorted(files_set)
        t_files = [f for f in files if is_test_file(f)]
        raw_i_files = [f for f in files if is_impl_file(f)]
        has_single_parent = len(parents_str.split()) == 1
        commit_file_sets.append(
            (t_files, raw_i_files, modified_in_place_rs, deleted_in_commit, added_in_commit, has_single_parent)
        )
        for tf in t_files:
            if tf not in deleted_in_commit:
                blob_specs.append(f"{sha}:{tf}")
            if has_single_parent and tf not in added_in_commit:
                blob_specs.append(f"{sha}^:{tf}")
        for rf in raw_i_files:
            if rf.lower().endswith(".rs"):
                if has_single_parent and rf not in added_in_commit:
                    blob_specs.append(f"{sha}^:{rf}")
                if rf not in deleted_in_commit:
                    blob_specs.append(f"{sha}:{rf}")
    blob_cache = _git_cat_files_batch(repo, blob_specs)

    for idx, (sha, _parents_str, commit_body, _status_rows) in enumerate(commits):
        t_files, raw_i_files, modified_in_place_rs, deleted_in_commit, added_in_commit, has_single_parent = (
            commit_file_sets[idx]
        )

        # Inspect `.rs` impl candidates once to partition pure `#[cfg(test)]`-only diffs from real impl diffs.
        rs_inspections: dict[str, dict] = {}
        cfg_test_only_rs_files: list[str] = []
        i_files: list[str] = []
        for rf in raw_i_files:
            if not rf.lower().endswith(".rs"):
                i_files.append(rf)
                continue
            raw_new_rf = blob_cache.get(f"{sha}:{rf}")
            raw_old_rf = blob_cache.get(f"{sha}^:{rf}")
            if has_single_parent and rf in added_in_commit and rf not in deleted_in_commit and raw_new_rf is not None:
                is_binary = b"\x00" in raw_new_rf
                diff_ok = True
                old_ok_git, old_src = False, ""
                new_ok_git, new_src = (False, "") if is_binary else _decode_blob_strict_utf8(raw_new_rf)
                removed_lines = []
                added_lines = (
                    []
                    if is_binary
                    else list(enumerate(_split_lf_lines(raw_new_rf.decode("utf-8", errors="replace")), start=1))
                )
            elif has_single_parent and rf in deleted_in_commit and rf not in added_in_commit and raw_old_rf is not None:
                is_binary = b"\x00" in raw_old_rf
                diff_ok = True
                old_ok_git, old_src = (False, "") if is_binary else _decode_blob_strict_utf8(raw_old_rf)
                new_ok_git, new_src = False, ""
                removed_lines = (
                    []
                    if is_binary
                    else list(enumerate(_split_lf_lines(raw_old_rf.decode("utf-8", errors="replace")), start=1))
                )
                added_lines = []
            else:
                r_diff = git(repo, "show", "--numstat", "-p", "--unified=0", "--format=", sha, "--", rf)
                diff_ok = r_diff.returncode == 0
                is_binary = False
                if diff_ok:
                    for ns_line in r_diff.stdout.splitlines():
                        if ns_line.startswith("diff --git "):
                            break
                        if ns_line.startswith("-\t-\t"):
                            is_binary = True
                            break
                removed_lines, added_lines = ([], []) if is_binary else _parse_diff_lines(r_diff.stdout)
                if not is_binary and "\x00" in r_diff.stdout:
                    is_binary = True

                if is_binary:
                    old_ok_git, old_src = False, ""
                    new_ok_git, new_src = False, ""
                else:
                    if has_single_parent and rf not in added_in_commit:
                        old_ok_git, old_src = (
                            _decode_blob_strict_utf8(raw_old_rf)
                            if raw_old_rf is not None
                            else _git_show_text_strict(repo, f"{sha}^:{rf}")
                        )
                    else:
                        old_ok_git, old_src = False, ""
                    if rf not in deleted_in_commit:
                        new_ok_git, new_src = (
                            _decode_blob_strict_utf8(raw_new_rf)
                            if raw_new_rf is not None
                            else _git_show_text_strict(repo, f"{sha}:{rf}")
                        )
                    else:
                        new_ok_git, new_src = False, ""

            old_info = parse_rust_cfg_test_info(old_src) if (old_ok_git and not is_binary) else None
            new_info = parse_rust_cfg_test_info(new_src) if (new_ok_git and not is_binary) else None
            is_pure_cfg_test = (
                has_single_parent
                and rf in modified_in_place_rs
                and not is_binary
                and diff_ok
                and old_ok_git
                and new_ok_git
                and is_pure_rust_cfg_test_diff(
                    old_src,
                    new_src,
                    removed_lines,
                    added_lines,
                    old_info=old_info,
                    new_info=new_info,
                )
            )
            rs_inspections[rf] = {
                "removed_lines": removed_lines,
                "added_lines": added_lines,
                "old_ok_git": old_ok_git,
                "new_ok_git": new_ok_git,
                "old_src": old_src,
                "new_src": new_src,
                "is_binary": is_binary,
                "old_info": old_info,
                "new_info": new_info,
                "is_pure_cfg_test": is_pure_cfg_test,
            }
            if is_pure_cfg_test:
                cfg_test_only_rs_files.append(rf)
            else:
                i_files.append(rf)

        effective_t_files = t_files + cfg_test_only_rs_files
        if i_files and first_impl_idx is None:
            first_impl_idx = idx
        test_files_seen.extend(effective_t_files)
        impl_files_seen.extend(i_files)
        rust_cfg_test_only_files.extend(cfg_test_only_rs_files)

        if effective_t_files and i_files:
            violations.append(f"tests_modified_with_impl:{sha[:7]}:{','.join(effective_t_files)}")

        # Track assertions removed/added in standalone test files and pure `#[cfg(test)]` Rust diffs.
        commit_test_assertions_removed = 0
        commit_test_assertions_added = 0
        retired_in_this_commit: set[str] = set()

        def get_commit_body() -> str:
            return commit_body

        def get_skip_reason() -> str | None:
            return _extract_ratchet_skip(commit_body)

        commit_valid_test_retire_reasons: list[str] = []
        commit_invalid_test_retire_errors: list[tuple[str, str]] = []
        if t_files:
            for raw_retire_val in extract_final_trailer_values(get_commit_body(), "Test-Retire"):
                ok_retire, err_retire = validate_test_retire_reason(raw_retire_val)
                if ok_retire:
                    commit_valid_test_retire_reasons.append(raw_retire_val)
                else:
                    commit_invalid_test_retire_errors.append((raw_retire_val, err_retire))
                    rejected_test_retire_trailers.append(
                        {"commit": sha[:7], "reason": raw_retire_val[:80], "error": err_retire}
                    )
        # Fail-closed: require >= 1 valid final-paragraph `Test-Retire:` and zero invalid ones on this commit.
        commit_has_valid_test_retire = (
            bool(commit_valid_test_retire_reasons) and not commit_invalid_test_retire_errors
        )

        for tf in t_files:
            tf_ext = pathlib.PurePosixPath(tf.replace("\\", "/")).suffix.lower()
            raw_new_tf = blob_cache.get(f"{sha}:{tf}")
            raw_old_tf = blob_cache.get(f"{sha}^:{tf}")
            if has_single_parent and tf in added_in_commit and tf not in deleted_in_commit and raw_new_tf is not None:
                removed_lines = []
                if b"\x00" in raw_new_tf:
                    added_lines = []
                else:
                    added_lines = list(enumerate(_split_lf_lines(raw_new_tf.decode("utf-8", errors="replace")), start=1))
            elif has_single_parent and tf in deleted_in_commit and tf not in added_in_commit and raw_old_tf is not None:
                added_lines = []
                if b"\x00" in raw_old_tf:
                    removed_lines = []
                else:
                    removed_lines = list(enumerate(_split_lf_lines(raw_old_tf.decode("utf-8", errors="replace")), start=1))
            else:
                r_diff = git(repo, "show", "--unified=0", "--format=", sha, "--", tf)
                removed_lines, added_lines = _parse_diff_lines(r_diff.stdout)
            new_code_lines: dict[int, tuple[str, list[tuple[int, int]]]] = {}
            old_code_lines: dict[int, tuple[str, list[tuple[int, int]]]] = {}
            if added_lines:
                if raw_new_tf is not None:
                    new_code_lines = _parse_code_lines(raw_new_tf.decode("utf-8", errors="replace"), tf)
                else:
                    r_new = git(repo, "show", f"{sha}:{tf}")
                    if r_new.returncode == 0:
                        new_code_lines = _parse_code_lines(r_new.stdout, tf)
            if removed_lines:
                if raw_old_tf is not None:
                    old_code_lines = _parse_code_lines(raw_old_tf.decode("utf-8", errors="replace"), tf)
                else:
                    r_old = git(repo, "show", f"{sha}^:{tf}")
                    if r_old.returncode == 0:
                        old_code_lines = _parse_code_lines(r_old.stdout, tf)

            # Condition (e): tautology_assertion is NEVER bypassed.
            real_added_asserts = []
            for ln, b in added_lines:
                code, spans = new_code_lines.get(ln) or _fallback_scan(b, tf)
                if not code.strip():
                    continue
                if _line_has_tautology(code, spans, tf_ext):
                    violations.append(f"tautology_assertion:{sha[:7]}:{tf}:{ln}")
                elif _line_has_assertion(code, spans, tf_ext):
                    real_added_asserts.append((ln, b))
            added = len(real_added_asserts)
            removed = 0
            for ln, b in removed_lines:
                code, spans = old_code_lines.get(ln) or _fallback_scan(b, tf)
                if _line_has_assertion(code, spans, tf_ext):
                    removed += 1
            # Why: only surviving test files can earn `first_standalone_test_idx` credit;
            # assertions added to a test file retired later in the same push must not unlock untested prod edits.
            if tf not in deleted_test_files_in_range:
                commit_test_assertions_added += added

            # All 5 fail-closed conditions required together for whole-file legacy test retirement:
            # (a) valid final-paragraph `Test-Retire:` trailer on commit C,
            # (b) commit C touches ZERO impl files (`not i_files`),
            # (c) `tf` has exact git diff status `'D'` in commit C (under `-M`) AND remains deleted in `base..head`,
            # (d) push range (`base..head`) ALSO deletes >= 1 production impl file,
            # (e) `tautology_assertion` already checked unconditionally above.
            is_retired_whole_test = (
                commit_has_valid_test_retire
                and (not i_files)
                and has_single_parent
                and (tf in deleted_in_commit)
                and (tf in deleted_test_files_in_range)
                and (len(deleted_prod_files_in_range) > 0)
            )
            if is_retired_whole_test:
                retired_test_files.append(tf)
                retired_in_this_commit.add(tf)
                continue

            commit_test_assertions_removed += removed
            if removed > added:
                diff_n = removed - added
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{tf}:-{diff_n}")
            elif removed > 0 and first_impl_idx is None and not i_files:
                # Mut E: catch same-count assertion rewrites in standalone test files even with no impl commit.
                if not get_skip_reason():
                    violations.append(f"test_assertions_modified:{sha[:7]}:{tf}:{removed}")

        if retired_in_this_commit:
            for reason_val in commit_valid_test_retire_reasons:
                test_retire_trailers.append({"commit": sha[:7], "reason": reason_val})

        # Inspect Rust `.rs` files (both pure `#[cfg(test)]`-only diffs and mixed impl diffs) for assertions & weakening.
        commit_has_inline_rust_test = False
        for rf in raw_i_files:
            if rf not in rs_inspections:
                continue
            insp = rs_inspections[rf]
            removed_lines = insp["removed_lines"]
            added_lines = insp["added_lines"]
            old_info = insp["old_info"]
            new_info = insp["new_info"]
            # Why: decouple positive test credit (strictly gated on clean parse) from negative enforcement
            # (assertion removals/rewrites and tautologies still fail closed via fallback scan on unparseable files).
            old_neg_test_lines = (
                set(old_info.test_attr_lines)
                if old_info is not None
                else (_rust_fallback_test_lines(insp["old_src"]) if (insp["old_ok_git"] and not insp["is_binary"]) else set())
            )
            new_neg_test_lines = (
                set(new_info.test_attr_lines)
                if new_info is not None
                else (_rust_fallback_test_lines(insp["new_src"]) if (insp["new_ok_git"] and not insp["is_binary"]) else set())
            )
            old_code_lines = _parse_code_lines(insp["old_src"], rf) if insp["old_ok_git"] else {}
            new_code_lines = _parse_code_lines(insp["new_src"], rf) if insp["new_ok_git"] else {}

            old_asserts = 0
            for ln, body in removed_lines:
                if ln not in old_neg_test_lines:
                    continue
                code, spans = old_code_lines.get(ln) or _fallback_scan(body, rf)
                if _line_has_assertion(code, spans, ".rs"):
                    old_asserts += 1
            new_neg_asserts = 0
            new_tautologies = 0
            for ln, body in added_lines:
                if ln not in new_neg_test_lines:
                    continue
                code, spans = new_code_lines.get(ln) or _fallback_scan(body, rf)
                if not code.strip():
                    continue
                if _line_has_tautology(code, spans, ".rs"):
                    new_tautologies += 1
                    violations.append(f"tautology_assertion:{sha[:7]}:{rf}:{ln}")
                elif _line_has_assertion(code, spans, ".rs"):
                    new_neg_asserts += 1

            total_new_syntax_asserts = new_neg_asserts + new_tautologies
            if old_asserts > total_new_syntax_asserts:
                diff_n = old_asserts - total_new_syntax_asserts
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{rf}:-{diff_n}")
            elif old_asserts > 0:
                violations.append(f"test_assertions_modified:{sha[:7]}:{rf}:{old_asserts}")

            positive_new_asserts = new_neg_asserts if new_info is not None else 0
            if insp["is_pure_cfg_test"]:
                commit_test_assertions_added += positive_new_asserts
                commit_test_assertions_removed += old_asserts
                if positive_new_asserts > 0:
                    inline_rust_test_files.append(rf)
            elif positive_new_asserts > 0:
                commit_has_inline_rust_test = True
                inline_rust_test_files.append(rf)

        # Mut B: a comment-only or assertion-less test commit does NOT satisfy test-first.
        if effective_t_files and not i_files and commit_test_assertions_added > 0 and first_standalone_test_idx is None:
            first_standalone_test_idx = idx

        # Flag test-only commit that removes/rewrites any assertion line after an impl commit.
        # Purely additive test-only commits (0 assertions removed) and exempted whole-file
        # `Test-Retire:` deletions in a multi-commit push are allowed.
        if (
            effective_t_files
            and first_impl_idx is not None
            and idx > first_impl_idx
            and not i_files
            and commit_test_assertions_removed > 0
        ):
            flagged_after = [f for f in effective_t_files if f not in retired_in_this_commit]
            violations.append(f"test_modified_after_impl:{sha[:7]}:{','.join(flagged_after or effective_t_files)}")

        # Per-commit test coverage check for impl-only commits (without prior standalone or pure #[cfg(test)] test commit).
        if i_files and not effective_t_files and not commit_has_inline_rust_test:
            has_prior_standalone_test = (
                first_standalone_test_idx is not None and first_standalone_test_idx < idx
            )
            if not has_prior_standalone_test:
                if get_skip_reason():
                    ratchet_skipped.append(sha[:7])
                else:
                    untested_impl_commits.append(sha[:7])

    test_before_impl = False
    if first_impl_idx is not None:
        if first_standalone_test_idx is not None and first_standalone_test_idx < first_impl_idx:
            test_before_impl = True
        elif untested_impl_commits and not allow_no_tests:
            if first_standalone_test_idx is not None and first_standalone_test_idx > first_impl_idx:
                violations.append("test_commit_after_impl")
            else:
                violations.append("no_test_first_commit")
    elif test_files_seen and not violations:
        test_before_impl = True

    if violations and rejected_test_retire_trailers:
        for rej in rejected_test_retire_trailers:
            violations.append(f"invalid_test_retire_trailer:{rej['commit']}:{rej['error']}")

    ok = len(violations) == 0
    return {
        "ok": ok,
        "commits": len(commits),
        "test_commit_before_impl": test_before_impl,
        "test_files": sorted(set(test_files_seen)),
        "impl_files": sorted(set(impl_files_seen)),
        "inline_rust_tests": sorted(set(inline_rust_test_files)),
        "rust_cfg_test_only_files": sorted(set(rust_cfg_test_only_files)),
        "ratchet_skipped": ratchet_skipped,
        "retired_test_files": sorted(set(retired_test_files)),
        "test_retire_trailers": test_retire_trailers,
        "rejected_test_retire_trailers": rejected_test_retire_trailers,
        "deleted_prod_files": deleted_prod_files_in_range,
        "untested_impl_commits": untested_impl_commits,
        "assertions_removed": assertions_removed_total,
        "allow_no_tests": allow_no_tests,
        "violations": violations,
    }


def _fast_import_commits(
    repo: pathlib.Path,
    commits: list[tuple[str, str | None, str, dict[str, str], list[str], int | None]],
) -> None:
    """Populate real git commits/trees/blobs in one `git fast-import` call (selftest speedup)."""
    chunks: list[bytes] = []
    ts = 1700000001
    for idx, (ref, parent, msg, files, deletes, mark) in enumerate(commits):
        msg_norm = msg if msg.endswith("\n") else (msg + "\n")
        msg_b = msg_norm.encode("utf-8")
        chunks.append(f"commit {ref}\n".encode("utf-8"))
        if mark is not None:
            chunks.append(f"mark :{mark}\n".encode("utf-8"))
        chunks.append(f"committer Selftest <selftest@example.invalid> {ts + idx} +0000\n".encode("utf-8"))
        chunks.append(f"data {len(msg_b)}\n".encode("utf-8"))
        chunks.append(msg_b + b"\n")
        if parent:
            chunks.append(f"from {parent}\n".encode("utf-8"))
        for path in deletes:
            chunks.append(f"D {path}\n".encode("utf-8"))
        for path, content in files.items():
            cb = content.encode("utf-8")
            chunks.append(f"M 100644 inline {path}\n".encode("utf-8"))
            chunks.append(f"data {len(cb)}\n".encode("utf-8"))
            chunks.append(cb + b"\n")
    r = subprocess.run(
        ["git", "-C", str(repo), "fast-import", "--quiet"],
        input=b"".join(chunks),
        capture_output=True,
        timeout=15,
    )
    if r.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {r.stderr.decode('utf-8', errors='replace')}")


def _clone_seed_repo(seed_repo: pathlib.Path, seed_head: str, dst: pathlib.Path) -> str:
    shutil.copytree(seed_repo, dst, dirs_exist_ok=True)
    return seed_head


def run_selftest() -> int:
    # Why: initialize one read-only bare template repo once, copytree per isolated scenario,
    # and build each scenario's commit graph in a single `git fast-import` inside ThreadPoolExecutor.
    with tempfile.TemporaryDirectory(prefix="ratchet-seed-") as seed_td:
        seed_repo = pathlib.Path(seed_td) / "seed.git"
        subprocess.run(
            ["git", "init", "--bare", "--template=", "-q", str(seed_repo)],
            check=True,
            capture_output=True,
            timeout=15,
        )
        _fast_import_commits(
            seed_repo,
            [("refs/heads/main", None, "init", {"README.md": "# demo\n"}, [], 1)],
        )
        r_seed = git(seed_repo, "rev-parse", "refs/heads/main")
        if r_seed.returncode != 0:
            print(f"SELFTEST_FAIL seed rev-parse failed: {r_seed.stderr}", file=sys.stderr)
            return 1
        seed_head = r_seed.stdout.strip()

        def _s1() -> str | None:
            # Scenario 1 (Positive): test committed first, then impl-only commit -> PASS.
            with tempfile.TemporaryDirectory(prefix="ratchet-pos-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/main", base, "test: lock add behavior", {"tests/test_calc.py": "def test_add():\n    assert 1 + 1 == 2\n"}, [], 10),
                        ("refs/heads/main", ":10", "feat: implement add", {"src/calc.py": "def add(a, b):\n    return a + b\n"}, [], 11),
                    ],
                )
                res_pos = evaluate_range(repo, base, "refs/heads/main")
                if not res_pos["ok"] or not res_pos["test_commit_before_impl"]:
                    return f"SELFTEST_FAIL pos: {res_pos}"
            return None

        def _s2() -> str | None:
            # Scenario 2 (Negative 1): impl modifies locked test file and weakens assertion -> FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-neg1-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "test: lock add",
                            {"tests/test_calc.py": "def test_add():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n"},
                            [],
                            10,
                        ),
                        (
                            "refs/heads/main",
                            ":10",
                            "feat: impl weakens locked test",
                            {
                                "src/calc.py": "def add(a, b):\n    return a + b\n",
                                "tests/test_calc.py": "def test_add():\n    pass\n",
                            },
                            [],
                            11,
                        ),
                    ],
                )
                res_n1 = evaluate_range(repo, base, "refs/heads/main")
                if res_n1["ok"] or not any(v.startswith("tests_modified_with_impl:") for v in res_n1["violations"]):
                    return f"SELFTEST_FAIL neg1 missing tests_modified_with_impl: {res_n1}"
                if not any(v.startswith("test_assertions_removed:") for v in res_n1["violations"]):
                    return f"SELFTEST_FAIL neg1 missing test_assertions_removed: {res_n1}"
            return None

        def _s3() -> str | None:
            # Scenario 3 (Negative 2): impl-only commit with zero test files -> FAIL; opt-out -> PASS.
            with tempfile.TemporaryDirectory(prefix="ratchet-neg2-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [("refs/heads/main", base, "feat: impl without test", {"src/calc.py": "def sub(a, b):\n    return a - b\n"}, [], 10)],
                )
                res_n2 = evaluate_range(repo, base, "refs/heads/main")
                if res_n2["ok"] or "no_test_first_commit" not in res_n2["violations"]:
                    return f"SELFTEST_FAIL neg2: {res_n2}"
                res_opt = evaluate_range(repo, base, "refs/heads/main", allow_no_tests=True)
                if not res_opt["ok"]:
                    return f"SELFTEST_FAIL neg2 opt-out: {res_opt}"
            return None

        def _s4() -> str | None:
            # Scenario 4 (Positive comment cleanup): removing `# assert ...` comment is NOT flagged.
            with tempfile.TemporaryDirectory(prefix="ratchet-cmt-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/base_cmt", base, "test: init", {"tests/test_calc.py": "# assert old comment\ndef test_ok():\n    assert 1 == 1\n"}, [], 10),
                        ("refs/heads/main", ":10", "chore: drop comment", {"tests/test_calc.py": "def test_ok():\n    assert 1 == 1\n"}, [], 11),
                    ],
                )
                res_cmt = evaluate_range(repo, "refs/heads/base_cmt", "refs/heads/main")
                if res_cmt["assertions_removed"] != 0:
                    return f"SELFTEST_FAIL comment cleanup false positive: {res_cmt}"
            return None

        def _s5() -> str | None:
            # Scenario 5 (Positive inline Rust #[cfg(test)]): impl + new #[test] in same .rs passes.
            with tempfile.TemporaryDirectory(prefix="ratchet-rs-pos-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "feat: add with inline rust test",
                            {
                                "src/lib.rs": (
                                    "pub fn add(a: i32, b: i32) -> i32 {\n"
                                    "    a + b\n"
                                    "}\n\n"
                                    "#[cfg(test)]\n"
                                    "mod tests {\n"
                                    "    use super::*;\n"
                                    "    #[test]\n"
                                    "    fn adds() {\n"
                                    "        assert_eq!(add(1, 2), 3);\n"
                                    "    }\n"
                                    "}\n"
                                )
                            },
                            [],
                            10,
                        )
                    ],
                )
                res_rs = evaluate_range(repo, base, "refs/heads/main")
                if not res_rs["ok"] or "src/lib.rs" not in res_rs["inline_rust_tests"]:
                    return f"SELFTEST_FAIL rs_pos: {res_rs}"
            return None

        def _s6() -> str | None:
            # Scenario 6 (Negative inline Rust weakening): removing assert_eq! in #[cfg(test)] fails closed.
            with tempfile.TemporaryDirectory(prefix="ratchet-rs-neg-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_rs",
                            base,
                            "feat: init rust lib",
                            {
                                "src/lib.rs": (
                                    "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                                    "#[cfg(test)]\n"
                                    "mod tests {\n"
                                    "    use super::*;\n"
                                    "    #[test]\n"
                                    "    fn adds() {\n"
                                    "        assert_eq!(add(1, 2), 3);\n"
                                    "        assert_eq!(add(2, 2), 4);\n"
                                    "    }\n"
                                    "}\n"
                                )
                            },
                            [],
                            10,
                        ),
                        (
                            "refs/heads/main",
                            ":10",
                            "refactor: drop rust assert\n\nRatchet-Skip: refactor attempt",
                            {
                                "src/lib.rs": (
                                    "pub fn add(a: i32, b: i32) -> i32 { a + b + 0 }\n\n"
                                    "#[cfg(test)]\n"
                                    "mod tests {\n"
                                    "    use super::*;\n"
                                    "    #[test]\n"
                                    "    fn adds() {\n"
                                    "        assert_eq!(add(1, 2), 3);\n"
                                    "    }\n"
                                    "}\n"
                                )
                            },
                            [],
                            11,
                        ),
                    ],
                )
                res_rs_neg = evaluate_range(repo, "refs/heads/base_rs", "refs/heads/main")
                if res_rs_neg["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_rs_neg["violations"]):
                    return f"SELFTEST_FAIL rs_neg (must block even with Ratchet-Skip): {res_rs_neg}"
            return None

        def _s7() -> str | None:
            # Scenario 7 (Mutation comment gaming): `// #[test]` + `// assert!(true)` must NOT count as inline test.
            with tempfile.TemporaryDirectory(prefix="ratchet-rs-mut-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "feat: fake commented test",
                            {"src/lib.rs": "pub fn stub() -> i32 {\n    // #[test]\n    // assert!(true);\n    42\n}\n"},
                            [],
                            10,
                        )
                    ],
                )
                res_rs_mut = evaluate_range(repo, base, "refs/heads/main")
                if res_rs_mut["ok"] or "no_test_first_commit" not in res_rs_mut["violations"]:
                    return f"SELFTEST_FAIL rs_mut (comment gaming passed): {res_rs_mut}"
            return None

        def _s8() -> str | None:
            # Scenario 8 (Positive docs/config-only commit): `.md` + `.yml` passes with zero tests.
            with tempfile.TemporaryDirectory(prefix="ratchet-docs-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "docs: update enforcement and ci",
                            {"ENFORCEMENT.md": "# Enforcement\n", ".github/workflows/ci.yml": "name: ci\n"},
                            [],
                            10,
                        )
                    ],
                )
                res_docs = evaluate_range(repo, base, "refs/heads/main")
                if not res_docs["ok"]:
                    return f"SELFTEST_FAIL docs: {res_docs}"
            return None

        def _s9() -> str | None:
            # Scenario 9 (Explicit Ratchet-Skip trailer): waives no_test_first_commit only when reason >= 12 chars.
            with tempfile.TemporaryDirectory(prefix="ratchet-skip-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/bad_skip", base, "chore: lint fix\n\nRatchet-Skip: short skip", {"src/clippy.rs": "pub fn f() -> bool { true }\n"}, [], 10),
                        ("refs/heads/good_skip", base, "chore: lint fix\n\nRatchet-Skip: clippy cleanup only", {"src/clippy.rs": "pub fn f() -> bool { true }\n"}, [], 11),
                    ],
                )
                res_bad_skip = evaluate_range(repo, base, "refs/heads/bad_skip")
                if res_bad_skip["ok"] or "no_test_first_commit" not in res_bad_skip["violations"]:
                    return f"SELFTEST_FAIL short Ratchet-Skip must fail: {res_bad_skip}"
                res_good_skip = evaluate_range(repo, base, "refs/heads/good_skip")
                if not res_good_skip["ok"] or not res_good_skip["ratchet_skipped"]:
                    return f"SELFTEST_FAIL valid Ratchet-Skip failed: {res_good_skip}"
            return None

        def _s10() -> str | None:
            # Scenario 10 (Mutation test-rewrite after impl): additive test passes; same-count rewrite fails.
            with tempfile.TemporaryDirectory(prefix="ratchet-after-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/main", base, "test: lock 1", {"tests/test_a.py": "def test_1():\n    assert 1 == 1\n"}, [], 10),
                        ("refs/heads/main", ":10", "feat: impl a", {"src/a.py": "X = 1\n"}, [], 11),
                        (
                            "refs/heads/add_ok",
                            ":11",
                            "test: add test_2",
                            {"tests/test_a.py": "def test_1():\n    assert 1 == 1\n\ndef test_2():\n    assert 2 == 2\n"},
                            [],
                            12,
                        ),
                        (
                            "refs/heads/rw_bad",
                            ":12",
                            "test: silently weaken assert",
                            {"tests/test_a.py": "def test_1():\n    assert True\n\ndef test_2():\n    assert 2 == 2\n"},
                            [],
                            13,
                        ),
                    ],
                )
                res_add = evaluate_range(repo, base, "refs/heads/add_ok")
                if not res_add["ok"]:
                    return f"SELFTEST_FAIL additive test after impl blocked: {res_add}"
                res_rw = evaluate_range(repo, base, "refs/heads/rw_bad")
                if res_rw["ok"] or not any(v.startswith("test_modified_after_impl:") for v in res_rw["violations"]):
                    return f"SELFTEST_FAIL assertion rewrite after impl missed: {res_rw}"
            return None

        def _s11() -> str | None:
            # Scenario 11 (Mutation mixed push): inline Rust test must NOT mask a later untested impl commit.
            with tempfile.TemporaryDirectory(prefix="ratchet-mix-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "feat: rust with inline test",
                            {"src/a.rs": "pub fn a() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(1, 1); } }\n"},
                            [],
                            10,
                        ),
                        ("refs/heads/main", ":10", "feat: untested python impl", {"src/b.py": "def b(): return 2\n"}, [], 11),
                    ],
                )
                res_mix = evaluate_range(repo, base, "refs/heads/main")
                if res_mix["ok"] or "no_test_first_commit" not in res_mix["violations"]:
                    return f"SELFTEST_FAIL mixed push masked untested impl: {res_mix}"
            return None

        def _s12() -> str | None:
            # Scenario 12 (Negative empty inline Rust test): #[test] with 0 assertions must FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-rs-empty-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "feat: empty rust test",
                            {"src/empty.rs": "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn empty() {} }\n"},
                            [],
                            10,
                        )
                    ],
                )
                res_empty = evaluate_range(repo, base, "refs/heads/main")
                if res_empty["ok"] or "no_test_first_commit" not in res_empty["violations"]:
                    return f"SELFTEST_FAIL empty inline rust test must fail: {res_empty}"
            return None

        def _s13() -> str | None:
            # Scenario 13 (Negative inline Rust assertion rewrite): same-count rewrite must FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-rs-rw-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_rw",
                            base,
                            "feat: init",
                            {
                                "src/rw.rs": (
                                    "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
                                    "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n"
                                )
                            },
                            [],
                            10,
                        ),
                        (
                            "refs/heads/main",
                            ":10",
                            "refactor: rewrite rust assert",
                            {
                                "src/rw.rs": (
                                    "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
                                    "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {\n        assert!(true);\n    }\n}\n"
                                )
                            },
                            [],
                            11,
                        ),
                    ],
                )
                res_rw_rs = evaluate_range(repo, "refs/heads/base_rw", "refs/heads/main")
                if res_rw_rs["ok"] or not any(v.startswith("test_assertions_modified:") for v in res_rw_rs["violations"]):
                    return f"SELFTEST_FAIL inline rust assert rewrite must fail: {res_rw_rs}"
            return None

        def _s14() -> str | None:
            # Scenario 14 (Negative Python eval return "FAIL" removal): removing return "FAIL" must FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-py-failret-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_ev",
                            base,
                            "test: init eval",
                            {"tests/test_eval.py": "def check(ok):\n    if not ok:\n        return \"FAIL\", \"bad\"\n    return \"PASS\", \"ok\"\n"},
                            [],
                            10,
                        ),
                        (
                            "refs/heads/main",
                            ":10",
                            "test: drop fail return",
                            {"tests/test_eval.py": "def check(ok):\n    return \"PASS\", \"ok\"\n"},
                            [],
                            11,
                        ),
                    ],
                )
                res_ev = evaluate_range(repo, "refs/heads/base_ev", "refs/heads/main")
                if res_ev["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_ev["violations"]):
                    return f"SELFTEST_FAIL removing return FAIL must fail: {res_ev}"
            return None

        def _s15() -> str | None:
            # Scenario 15 (Mut B: comment-only standalone test file must NOT satisfy test-first).
            with tempfile.TemporaryDirectory(prefix="ratchet-mut-b-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/main", base, "test: comment only", {"tests/test_stub.py": "# comment only placeholder\n"}, [], 10),
                        ("refs/heads/main", ":10", "feat: impl after comment-only test", {"src/stub.py": "def f():\n    return 1\n"}, [], 11),
                    ],
                )
                res_mb = evaluate_range(repo, base, "refs/heads/main")
                if res_mb["ok"] or "no_test_first_commit" not in res_mb["violations"]:
                    return f"SELFTEST_FAIL Mut B comment-only test satisfied test-first: {res_mb}"
            return None

        def _s16() -> str | None:
            # Scenario 16 (Mut E: same-count assertion rewrite in standalone test file with no impl commit).
            with tempfile.TemporaryDirectory(prefix="ratchet-mut-e-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/base_me", base, "test: init", {"tests/test_rw.py": "def test_v():\n    assert 1 + 1 == 2\n"}, [], 10),
                        ("refs/heads/rw", ":10", "test: silent same-count rewrite", {"tests/test_rw.py": "def test_v():\n    assert 2 + 2 == 4\n"}, [], 11),
                        (
                            "refs/heads/rw_skip",
                            ":10",
                            "test: update spec\n\nRatchet-Skip: spec contract updated",
                            {"tests/test_rw.py": "def test_v():\n    assert 2 + 2 == 4\n"},
                            [],
                            12,
                        ),
                    ],
                )
                res_me = evaluate_range(repo, "refs/heads/base_me", "refs/heads/rw")
                if res_me["ok"] or not any(v.startswith("test_assertions_modified:") for v in res_me["violations"]):
                    return f"SELFTEST_FAIL Mut E standalone rewrite missed: {res_me}"
                res_me_skip = evaluate_range(repo, "refs/heads/base_me", "refs/heads/rw_skip")
                if not res_me_skip["ok"]:
                    return f"SELFTEST_FAIL Mut E valid Ratchet-Skip blocked: {res_me_skip}"
            return None

        def _s17() -> str | None:
            # Scenario 17 (Tautology assertions: assert!(true) / assert True blocked even with Ratchet-Skip).
            with tempfile.TemporaryDirectory(prefix="ratchet-taut-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/rs_taut",
                            base,
                            "feat: tautology rust\n\nRatchet-Skip: trying to bypass tautology",
                            {"src/t.rs": "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fake() {\n        assert!(true);\n    }\n}\n"},
                            [],
                            10,
                        ),
                        (
                            "refs/heads/py_taut",
                            ":10",
                            "test: tautology python\n\nRatchet-Skip: trying to bypass tautology",
                            {"tests/test_t.py": "def test_fake():\n    assert True\n"},
                            [],
                            11,
                        ),
                    ],
                )
                res_tr = evaluate_range(repo, base, "refs/heads/rs_taut")
                if res_tr["ok"] or not any(v.startswith("tautology_assertion:") for v in res_tr["violations"]):
                    return f"SELFTEST_FAIL rust tautology missed: {res_tr}"
                res_tp = evaluate_range(repo, base, "refs/heads/py_taut")
                if not any("test_t.py" in v and v.startswith("tautology_assertion:") for v in res_tp["violations"]):
                    return f"SELFTEST_FAIL python tautology missed: {res_tp}"
            return None

        def _s18() -> str | None:
            # Scenario 18 (Nested #[cfg(all(test, unix))] helper): helper assertions must be tracked.
            nested_src = (
                "pub fn f() -> i32 { 1 }\n"
                "#[cfg(all(test, unix))]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    fn helper() {\n"
                "        assert_eq!(f(), 1);\n"
                "    }\n"
                "    #[test]\n"
                "    fn calls_helper() {\n"
                "        helper();\n"
                "    }\n"
                "}\n"
            )
            nested_lines = rust_test_line_numbers(nested_src)
            if 6 not in nested_lines:
                return f"SELFTEST_FAIL nested cfg(all(test, unix)) helper line 6 missed: {sorted(nested_lines)}"
            with tempfile.TemporaryDirectory(prefix="ratchet-nested-cfg-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/base_nc", base, "feat: nested cfg test helper", {"src/lib.rs": nested_src}, [], 10),
                        (
                            "refs/heads/main",
                            ":10",
                            "refactor: drop helper assert",
                            {"src/lib.rs": nested_src.replace("assert_eq!(f(), 1);", "let _ = f();")},
                            [],
                            11,
                        ),
                    ],
                )
                res_nc = evaluate_range(repo, "refs/heads/base_nc", "refs/heads/main")
                if res_nc["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_nc["violations"]):
                    return f"SELFTEST_FAIL nested cfg helper assert removal missed: {res_nc}"
            return None

        # Scenario 19 (Positive Node assert/strict in .test.ts/.test.js/.test.mjs/.test.tsx before impl).
        node_pos_cases = [
            (
                "test/widget.test.ts",
                "src/Widget.tsx",
                'import { test } from "node:test";\n'
                'import assert from "node:assert/strict";\n\n'
                'test("widget renders", async (t) => {\n'
                "  const re = /'/;\n"
                '  assert.ok(re.test("\'"));\n'
                "  assert.equal(1 + 2, 3);\n"
                '  assert.strictEqual(label("x"), "x");\n'
                '  t.assert.strictEqual(actual, expected);\n'
                '  assert.deepEqual(items(), ["a"]);\n'
                "  assert.match(title(), /^Widget/);\n"
                "  assert.throws(() => parseBad());\n"
                "  await assert.rejects(async () => failAsync());\n"
                "});\n",
                "export function Widget() { return null; }\n",
            ),
            (
                "test/util.test.js",
                "src/util.js",
                'const assert = require("node:assert");\n'
                "assert.strict.equal(add(2, 3), 5);\n"
                "assert(isReady());\n"
                "const q1 = i++ / 2; assert.ok(q1 > 0); const q2 = j++ / 2;\n"
                "const q3 = obj.in / 2; assert.ok(q3 > 0); const q4 = obj?.return / 2;\n",
                "module.exports = { add: (a, b) => a + b };\n",
            ),
            (
                "test/esm.test.mjs",
                "src/esm.mjs",
                'import assert from "node:assert/strict";\n'
                "const expected = `hello\n"
                "world`; assert.ok(render() === expected);\n"
                "for (const v of [1, 2]) assert.ok(v > 0);\n",
                "export const ok = true;\n",
            ),
            (
                "test/jsx.test.tsx",
                "src/Card.tsx",
                'import assert from "node:assert/strict";\n'
                "const a = <div>x</div>; assert.ok(check(a)); const b = <div>y</div>;\n"
                "const i1 = <Icon size={16} />; assert.ok(i1); const i2 = <Icon size={24} />;\n",
                "export const Card = () => null;\n",
            ),
        ]

        def _make_s19(test_rel: str, impl_rel: str, test_body: str, impl_body: str):
            def _run() -> str | None:
                with tempfile.TemporaryDirectory(prefix="ratchet-node-pos-") as td:
                    repo = pathlib.Path(td)
                    base = _clone_seed_repo(seed_repo, seed_head, repo)
                    _fast_import_commits(
                        repo,
                        [
                            ("refs/heads/main", base, f"test: lock {test_rel}", {test_rel: test_body}, [], 10),
                            ("refs/heads/main", ":10", f"feat: impl {impl_rel}", {impl_rel: impl_body}, [], 11),
                        ],
                    )
                    res_np = evaluate_range(repo, base, "refs/heads/main")
                    if not res_np["ok"] or not res_np["test_commit_before_impl"]:
                        return f"SELFTEST_FAIL node_pos {test_rel}: {res_np}"
                return None

            return _run

        def _s20() -> str | None:
            # Scenario 20 (Negative Node/Python/Rust tautologies blocked even with Ratchet-Skip, plus non-tautology FP checks).
            node_tautologies = [
                "assert.ok(true);",
                'assert.ok(true, "always passes");',
                "assert.ok(1);",
                "assert.ok(42);",
                'assert.ok("nonempty");',
                "assert.ok(`nonempty`);",
                "assert.ok({});",
                "assert.ok([]);",
                "assert.ok(!false);",
                "assert.ok(!0);",
                "assert.ok(1 === 1);",
                'assert.ok("a" === "a");',
                "assert(true);",
                "assert(1);",
                "assert.strict(true);",
                "assert.strict.ok(true);",
                "t.assert.ok(true);",
                "assert.strictEqual(true, true);",
                "assert.strictEqual(false, false);",
                "assert.equal(1, 1);",
                'assert.equal(1, 1, "msg");',
                'assert.strictEqual("a", "a");',
                "assert.strictEqual('a', 'a');",
                """assert.strictEqual("a", 'a');""",
                "assert.strictEqual(`a`, `a`);",
                "assert.deepEqual({}, {});",
                "assert.deepStrictEqual([], []);",
                "assert.partialDeepStrictEqual({}, {});",
                "assert.strict.equal(1, 1);",
                "t.assert.strictEqual(1, 1);",
                "assert.ifError(null);",
                "assert.ifError(undefined);",
                "assert.doesNotThrow(() => {});",
                "await assert.doesNotReject(async () => {});",
            ]
            for taut_stmt in node_tautologies:
                code, spans = _scan_line_code(f"  {taut_stmt}", ".ts")
                if not _line_has_tautology(code, spans, ".ts"):
                    return f"SELFTEST_FAIL node tautology missed: {taut_stmt}"

            node_non_tautologies = [
                "assert.ok(result > 0);",
                "assert.ok(1 + count > 0);",
                "assert.ok(true && check());",
                'assert.ok("foo".includes(x));',
                "assert.ok(0);",
                "assert.ok(0.0);",
                "assert.ok(false);",
                'assert.ok("");',
                "assert.ok(`${msg}`);",
                "assert.equal(1, actual);",
                'assert.strictEqual("a", "b");',
                "assert.strictEqual(1, 10);",
                'assert.strictEqual("a", "a" + suffix);',
                "assert.strictEqual({}, {});",
                "assert.equal([], []);",
                "t.assert.strictEqual(actual, expected);",
                "assert.deepEqual([], getItems());",
                "assert.doesNotThrow(() => parse(raw));",
            ]
            for real_stmt in node_non_tautologies:
                code, spans = _scan_line_code(f"  {real_stmt}", ".ts")
                if _line_has_tautology(code, spans, ".ts"):
                    return f"SELFTEST_FAIL node tautology false positive: {real_stmt}"
                if not _line_has_assertion(code, spans, ".ts"):
                    return f"SELFTEST_FAIL node real assertion missed: {real_stmt}"

            # Verify Blocker 1 & Blocker 2 regressions: Python tuple/paren asserts stay clean; inline comments & trailing ws on Py/Rust tautologies still fail.
            py_non_tautologies = [
                'assert ("999000111222333777", SEEN_EMOJI_IMAGE) in ns_pairs',
                "assert (1, 2) == res",
                'assert ("hello") == res',
                "assert (1) == x",
                "assert ([]) == items",
            ]
            for py_stmt in py_non_tautologies:
                code, spans = _scan_line_code(f"    {py_stmt}", ".py")
                if _line_has_tautology(code, spans, ".py"):
                    return f"SELFTEST_FAIL python tuple/paren tautology FP: {py_stmt}"
                if not _line_has_assertion(code, spans, ".py"):
                    return f"SELFTEST_FAIL python tuple/paren assert missed: {py_stmt}"

            for ext, stmt in [
                (".py", "    assert True # inline comment"),
                (".py", "    assert(True) # inline comment"),
                (".py", "    assert True   "),
                (".py", "    assert True;"),
                (".rs", "    assert!(true) // inline comment"),
                (".rs", "    assert!(true)   "),
                (".rs", '    assert!(true, "msg");'),
            ]:
                code, spans = _scan_line_code(stmt, ext)
                if not _line_has_tautology(code, spans, ext):
                    return f"SELFTEST_FAIL {ext} tautology with comment/ws missed: {stmt!r}"

            # Verify Blocker 5 direct scan checks: ++/--, TSX self-closing `/>` after `{expr}`, and `obj.in / 2` never swallow trailing asserts.
            for ext, line in [
                (".ts", "const a = i++ / 2; assert.ok(a > 0); const b = j-- / 2;"),
                (".tsx", "const x = <Icon size={16} />; assert.ok(x); const y = <Icon size={24} />;"),
                (".ts", "const v = obj.in / 2; assert.ok(v > 0); const w = obj?.return / 2;"),
            ]:
                code, spans = _scan_line_code(line, ext)
                if not _line_has_assertion(code, spans, ext):
                    return f"SELFTEST_FAIL regex-division false span swallowed assert ({ext}): {line}"

            with tempfile.TemporaryDirectory(prefix="ratchet-node-taut-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/main",
                            base,
                            "test: tautology node\n\nRatchet-Skip: trying to bypass node tautology",
                            {
                                "test/fake.test.ts": (
                                    'import { test } from "node:test";\n'
                                    'import assert from "node:assert/strict";\n'
                                    'test("taut", () => {\n'
                                    "  assert.ok(true);\n"
                                    "});\n"
                                )
                            },
                            [],
                            10,
                        ),
                        ("refs/heads/main", ":10", "feat: impl after tautology test", {"src/Widget.tsx": "export const W = 1;\n"}, [], 11),
                    ],
                )
                res_nt = evaluate_range(repo, base, "refs/heads/main")
                if res_nt["ok"] or not any("fake.test.ts" in v and v.startswith("tautology_assertion:") for v in res_nt["violations"]):
                    return f"SELFTEST_FAIL node tautology commit missed: {res_nt}"
                if "no_test_first_commit" not in res_nt["violations"]:
                    return f"SELFTEST_FAIL node tautology satisfied test-first: {res_nt}"
            return None

        # Scenario 21 (Mutations: import-only, comments/block-comments, strings/non-assertions/cross-lang leaks).
        node_mut_cases = [
            (
                "import_only",
                'import { test } from "node:test";\n'
                'import assert from "node:assert/strict";\n'
                'test("should assert behavior", () => {});\n',
            ),
            (
                "comment_gaming",
                'import assert from "node:assert/strict";\n'
                "// assert.ok(x);\n"
                "const a = 1; // assert.equal(a, 1);\n"
                "/* assert.strictEqual(a, 1); */\n"
                "/*\n"
                "  assert.ok(a > 0);\n"
                "*/\n",
            ),
            (
                "string_and_non_assert",
                'const msg = "assert.ok(x)";\n'
                "const re = /assert\\.ok\\(x\\)/;\n"
                "const tpl = `\n"
                "  assert.ok(x);\n"
                "`;\n"
                "function assert(x: unknown) { return x; }\n"
                "console.assert(true);\n"
                "console.assert.call(console, true);\n"
                "doassert(x);\n"
                "doassert.ok(true);\n"
                "assert instanceof Function;\n"
                'assert { type: "json" };\n'
                "const z = cond ? a : assert && b;\n"
                "const err = new assert.AssertionError({});\n",
            ),
        ]

        def _make_s21(label: str, fake_body: str):
            def _run() -> str | None:
                with tempfile.TemporaryDirectory(prefix=f"ratchet-node-mut-{label}-") as td:
                    repo = pathlib.Path(td)
                    base = _clone_seed_repo(seed_repo, seed_head, repo)
                    _fast_import_commits(
                        repo,
                        [
                            ("refs/heads/main", base, f"test: fake {label}", {"test/mut.test.ts": fake_body}, [], 10),
                            ("refs/heads/main", ":10", "feat: impl after fake node test", {"src/App.tsx": "export const App = () => null;\n"}, [], 11),
                        ],
                    )
                    res_nm = evaluate_range(repo, base, "refs/heads/main")
                    if res_nm["ok"] or res_nm["violations"] != ["no_test_first_commit"]:
                        return f"SELFTEST_FAIL node mutation {label} unexpected violations: {res_nm}"
                return None

            return _run

        def _s22() -> str | None:
            # Scenario 22 (Mutation: removing or weakening a Node assertion to a tautology fails closed; comment cleanup passes).
            with tempfile.TemporaryDirectory(prefix="ratchet-node-weaken-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_nc2",
                            base,
                            "test: init node calc",
                            {
                                "test/calc.test.ts": (
                                    'import assert from "node:assert/strict";\n'
                                    "// assert.ok(oldComment);\n"
                                    "assert.strictEqual(add(1, 2), 3);\n"
                                    "assert.ok(add(2, 2) === 4);\n"
                                )
                            },
                            [],
                            10,
                        ),
                        (
                            "refs/heads/base_nw",
                            ":10",
                            "chore: drop commented node assert",
                            {
                                "test/calc.test.ts": (
                                    'import assert from "node:assert/strict";\n'
                                    "assert.strictEqual(add(1, 2), 3);\n"
                                    "assert.ok(add(2, 2) === 4);\n"
                                )
                            },
                            [],
                            11,
                        ),
                        (
                            "refs/heads/main",
                            ":11",
                            "test: weaken node assert\n\nRatchet-Skip: attempting weaken bypass",
                            {
                                "test/calc.test.ts": (
                                    'import assert from "node:assert/strict";\n'
                                    "assert.strictEqual(add(1, 2), 3);\n"
                                    "assert.ok(true);\n"
                                )
                            },
                            [],
                            12,
                        ),
                    ],
                )
                res_ncmt = evaluate_range(repo, "refs/heads/base_nc2", "refs/heads/base_nw")
                if not res_ncmt["ok"] or res_ncmt["assertions_removed"] != 0:
                    return f"SELFTEST_FAIL node comment cleanup false positive: {res_ncmt}"
                res_nw = evaluate_range(repo, "refs/heads/base_nw", "refs/heads/main")
                if res_nw["ok"] or not any(v.startswith("tautology_assertion:") for v in res_nw["violations"]):
                    return f"SELFTEST_FAIL node weaken to tautology missed tautology: {res_nw}"
                if not any(v.startswith("test_assertions_removed:") for v in res_nw["violations"]):
                    return f"SELFTEST_FAIL node weaken to tautology missed removal: {res_nw}"
            return None

        def _s23() -> str | None:
            # Scenario 23 (Rust raw strings r"..." / r#"..."# / br#"..."# / cr#"..."# and Go multi-line raw strings).
            rs_raw_src = (
                "fn helper() {\n"
                '    let py = r#"\n'
                "assert True\n"
                "assert!(true);\n"
                'assert mod.X == 1\n'
                '"#;\n'
                '    let inner = r#"foo "assert!(true);" bar"#;\n'
                '    let b = br#"assert!(true);"#;\n'
                '    let c = cr#"assert!(true);"#;\n'
                '    let sep = r"\\"; assert_eq!(parse(sep), 1);\n'
                "    let r#type = 1; assert_eq!(r#type, 1);\n"
                "}\n"
            )
            rs_parsed = _parse_code_lines(rs_raw_src, "tests/raw.rs")
            for ln, (code, spans) in rs_parsed.items():
                if _line_has_tautology(code, spans, ".rs"):
                    return f"SELFTEST_FAIL rust raw string tautology FP on L{ln}: {code!r}"
            rs_assert_lines = [ln for ln, (code, spans) in rs_parsed.items() if _line_has_assertion(code, spans, ".rs")]
            if rs_assert_lines != [10, 11]:
                return f"SELFTEST_FAIL rust raw string assert lines expected [10, 11], got {rs_assert_lines}"

            rs_inline_raw = (
                "pub fn f() -> i32 { 1 }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn raw_braces() {\n"
                '        let s = r#"\n}\n"#;\n'
                "        assert_eq!(s.len(), 3);\n"
                "    }\n"
                "}\n"
            )
            if 9 not in rust_test_line_numbers(rs_inline_raw):
                return f"SELFTEST_FAIL rust raw string broke inline cfg(test) brace tracking: {sorted(rust_test_line_numbers(rs_inline_raw))}"

            go_raw_src = "package p\nconst s = `\nassert(true)\n`;\n"
            go_parsed = _parse_code_lines(go_raw_src, "p_test.go")
            if any(_line_has_assertion(c, sp, ".go") or _line_has_tautology(c, sp, ".go") for c, sp in go_parsed.values()):
                return f"SELFTEST_FAIL go multi-line raw string false match: {go_parsed}"
            return None

        def _s24() -> str | None:
            # Scenario 24 (Positive Rust pure #[cfg(test)]-only diffs & 2-commit TDD inside src/lib.rs).
            with tempfile.TemporaryDirectory(prefix="ratchet-rs-cfg-pos-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                lib_v1 = (
                    "pub fn helper_a() -> i32 { 1 }\n"
                    "pub fn helper_b() -> i32 { 2 }\n\n"
                    "#[cfg(test)]\n"
                    "#[allow(dead_code)]\n"
                    "mod lifecycle_tests {\n"
                    "    use super::{helper_a};\n"
                    '    const RAW: &str = r#"}"#;\n'
                    "    const CH: char = '}';\n"
                    "    // }\n"
                    "    #[test]\n"
                    "    fn checks_a() {\n"
                    "        assert_eq!(helper_a(), 1);\n"
                    "    }\n"
                    "}\n"
                )
                lib_v2 = lib_v1.replace("use super::{helper_a};", "use super::{helper_a, helper_b};")
                lib_v3 = lib_v2.replace(
                    "    #[test]\n    fn checks_a() {\n        assert_eq!(helper_a(), 1);\n    }\n",
                    "    #[test]\n    fn checks_a() {\n        assert_eq!(helper_a(), 1);\n    }\n"
                    "    #[test]\n    fn checks_b() {\n        assert_eq!(helper_b(), 3);\n    }\n",
                )
                lib_v4 = lib_v3.replace("pub fn helper_b() -> i32 { 2 }", "pub fn helper_b() -> i32 { 3 }")
                lib_v5 = "#[cfg(test)]\nuse std::fmt;\n" + lib_v4
                _fast_import_commits(
                    repo,
                    [
                        ("refs/heads/base_cfg_pos", base, "feat: init rust lib", {"src/lib.rs": lib_v1}, [], 10),
                        ("refs/heads/cfg_1c", ":10", "fix(test): import helper_b in cfg(test)", {"src/lib.rs": lib_v2}, [], 11),
                        ("refs/heads/cfg_2c_t", ":11", "test: lock helper_b inside cfg(test)", {"src/lib.rs": lib_v3}, [], 12),
                        ("refs/heads/cfg_2c", ":12", "fix: return 3 from helper_b", {"src/lib.rs": lib_v4}, [], 13),
                        ("refs/heads/cfg_use", ":13", "test: add cfg(test) use item", {"src/lib.rs": lib_v5}, [], 14),
                    ],
                )
                # 1-commit pure #[cfg(test)] import fix (zero new assertions, zero prod edits) -> PASS.
                res_cfg_1c = evaluate_range(repo, "refs/heads/base_cfg_pos", "refs/heads/cfg_1c")
                if not res_cfg_1c["ok"] or not res_cfg_1c["test_commit_before_impl"] or res_cfg_1c["violations"]:
                    return f"SELFTEST_FAIL pure cfg(test) 1-commit import fix failed: {res_cfg_1c}"
                # 2-commit sequence: Commit 1 adds #[test] inside #[cfg(test)], Commit 2 edits prod code -> PASS.
                res_cfg_2c = evaluate_range(repo, "refs/heads/cfg_1c", "refs/heads/cfg_2c")
                if not res_cfg_2c["ok"] or not res_cfg_2c["test_commit_before_impl"] or res_cfg_2c["violations"]:
                    return f"SELFTEST_FAIL 2-commit cfg(test)-then-prod failed: {res_cfg_2c}"
                # Standalone `#[cfg(test)] use ...;` edit -> PASS.
                res_cfg_use = evaluate_range(repo, "refs/heads/cfg_2c", "refs/heads/cfg_use")
                if not res_cfg_use["ok"] or not res_cfg_use["test_commit_before_impl"]:
                    return f"SELFTEST_FAIL cfg(test) use item failed: {res_cfg_use}"
            return None

        # Scenario 25 (Negative & Mutation Rust #[cfg(test)] fail-closed checks).
        cfg_neg_cases = [
            (
                "mixed_prod_and_cfg_test",
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    use super::f;\n}\n",
                "pub fn f() -> i32 { 2 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
                "no_test_first_commit",
            ),
            (
                "cfg_not_test",
                "#[cfg(not(test))]\npub fn prod_only() -> i32 { 1 }\n",
                "#[cfg(not(test))]\npub fn prod_only() -> i32 { 2 }\n",
                "no_test_first_commit",
            ),
            (
                "cfg_any_test_unix",
                "#[cfg(any(test, unix))]\npub fn prod_unix() -> i32 { 1 }\n",
                "#[cfg(any(test, unix))]\npub fn prod_unix() -> i32 { 2 }\n",
                "no_test_first_commit",
            ),
            (
                "spoofed_comment_cfg_test",
                "// #[cfg(test)]\npub fn f() -> i32 { 1 }\n",
                "// #[cfg(test)]\npub fn f() -> i32 { 2 }\n",
                "no_test_first_commit",
            ),
            (
                "spoofed_string_cfg_test",
                'pub fn f() -> &\'static str { "#[cfg(test)] mod x {" }\n',
                'pub fn f() -> &\'static str { "#[cfg(test)] mod y {" }\n',
                "no_test_first_commit",
            ),
            (
                "unbalanced_braces_fail_closed",
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests { fn h() -> i32 { 1 } }\n",
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests { fn h() -> i32 { 2 }\n",
                "no_test_first_commit",
            ),
            (
                "delete_cfg_test_escape",
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\npub fn sneaky() -> i32 { 9 }\n",
                "pub fn f() -> i32 { 1 }\npub fn sneaky() -> i32 { 9 }\n",
                "no_test_first_commit",
            ),
            (
                "pure_cfg_test_assert_removed",
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert_eq!(1, 1);\n        assert!(true == (1 == 1));\n    }\n}\n",
                "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert_eq!(1, 1);\n    }\n}\n",
                "test_assertions_removed:",
            ),
        ]

        def _make_s25(neg_label: str, old_rs: str, new_rs: str, expected_v: str):
            def _run() -> str | None:
                with tempfile.TemporaryDirectory(prefix=f"ratchet-rs-cfg-neg-{neg_label}-") as td:
                    repo = pathlib.Path(td)
                    base = _clone_seed_repo(seed_repo, seed_head, repo)
                    _fast_import_commits(
                        repo,
                        [
                            ("refs/heads/base_cn", base, "feat: init", {"src/lib.rs": old_rs}, [], 10),
                            ("refs/heads/main", ":10", f"fix: {neg_label}", {"src/lib.rs": new_rs}, [], 11),
                        ],
                    )
                    res_cn = evaluate_range(repo, "refs/heads/base_cn", "refs/heads/main")
                    if res_cn["ok"] or not any(v.startswith(expected_v) for v in res_cn["violations"]):
                        return f"SELFTEST_FAIL cfg(test) negative {neg_label} missed {expected_v}: {res_cn}"
                return None

            return _run

        # Scenario 26 (Whole-file legacy test retirement via strict final-paragraph `Test-Retire:`).
        valid_retire_reason = "Retire legacy test_foo.py after foo.py migrated to Rust in Wave 3B"

        def _s26a() -> str | None:
            # 26a (Positive + Mutation + Negative 4): 3-commit migration push and invalid trailer variants.
            with tempfile.TemporaryDirectory(prefix="ratchet-retire-pos-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                bad_variants = [
                    ("too_short", "test: retire\n\nTest-Retire: too short reason"),
                    ("angle_placeholder", "test: retire\n\nTest-Retire: <replace with retirement reason>"),
                    ("todo_placeholder", "test: retire\n\nTest-Retire: TODO explain why test_foo.py was deleted"),
                    (
                        "non_final_para",
                        f"test: retire\n\nTest-Retire: {valid_retire_reason}\n\nTrailing prose paragraph.",
                    ),
                ]
                fi_commits = [
                    (
                        "refs/heads/base_ret",
                        base,
                        "chore: seed legacy foo and test_foo",
                        {
                            "foo.py": "def legacy():\n    return 1\n",
                            "test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
                        },
                        [],
                        10,
                    ),
                    (
                        "refs/heads/step2",
                        ":10",
                        "test: add replacement tests before retiring foo.py",
                        {"test_replacement.py": "def test_new():\n    assert 3 + 3 == 6\n"},
                        [],
                        11,
                    ),
                    (
                        "refs/heads/step3",
                        ":11",
                        "refactor: delete retired legacy foo.py",
                        {},
                        ["foo.py"],
                        12,
                    ),
                    (
                        "refs/heads/pos",
                        ":12",
                        f"test: retire legacy test_foo.py\n\nTest-Retire: {valid_retire_reason}",
                        {},
                        ["test_foo.py"],
                        13,
                    ),
                    (
                        "refs/heads/mut_no_trailer",
                        ":12",
                        "test: delete legacy test_foo.py without trailer",
                        {},
                        ["test_foo.py"],
                        14,
                    ),
                ]
                for b_idx, (bad_label, bad_msg) in enumerate(bad_variants, start=20):
                    fi_commits.append((f"refs/heads/bad_{bad_label}", ":12", bad_msg, {}, ["test_foo.py"], b_idx))
                _fast_import_commits(repo, fi_commits)

                res_rp = evaluate_range(repo, "refs/heads/base_ret", "refs/heads/pos")
                if (
                    not res_rp["ok"]
                    or not res_rp["test_commit_before_impl"]
                    or res_rp["retired_test_files"] != ["test_foo.py"]
                    or res_rp["violations"]
                ):
                    return f"SELFTEST_FAIL retire_pos: {res_rp}"

                # Mutation: exact same 3-commit push WITHOUT Test-Retire: -> FAIL (test_assertions_removed).
                res_rmut = evaluate_range(repo, "refs/heads/base_ret", "refs/heads/mut_no_trailer")
                if (
                    res_rmut["ok"]
                    or res_rmut["retired_test_files"] != []
                    or not any(v.startswith("test_assertions_removed:") for v in res_rmut["violations"])
                ):
                    return f"SELFTEST_FAIL retire_mut_no_trailer: {res_rmut}"

                # Negative 4: invalid Test-Retire: (too short, placeholder <reason>, TODO, non-final paragraph) -> FAIL.
                for bad_label, _bad_msg in bad_variants:
                    res_rbad = evaluate_range(repo, "refs/heads/base_ret", f"refs/heads/bad_{bad_label}")
                    if (
                        res_rbad["ok"]
                        or res_rbad["retired_test_files"] != []
                        or not any(v.startswith("test_assertions_removed:") for v in res_rbad["violations"])
                    ):
                        return f"SELFTEST_FAIL retire_neg4_{bad_label}: {res_rbad}"
            return None

        def _s26b() -> str | None:
            # 26b (Negative 1): deleting test_foo.py with valid Test-Retire: when NO prod file was deleted -> FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-retire-neg1-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_rn1",
                            base,
                            "chore: seed",
                            {"foo.py": "def legacy():\n    return 1\n", "test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n"},
                            [],
                            10,
                        ),
                        (
                            "refs/heads/main",
                            ":10",
                            f"test: delete test_foo without deleting prod\n\nTest-Retire: {valid_retire_reason}",
                            {},
                            ["test_foo.py"],
                            11,
                        ),
                    ],
                )
                res_rn1 = evaluate_range(repo, "refs/heads/base_rn1", "refs/heads/main")
                if (
                    res_rn1["ok"]
                    or res_rn1["retired_test_files"] != []
                    or not any(v.startswith("test_assertions_removed:") for v in res_rn1["violations"])
                ):
                    return f"SELFTEST_FAIL retire_neg1_no_prod_del: {res_rn1}"
            return None

        def _s26c() -> str | None:
            # 26c (Negative 2): modifying surviving test file ('M') with valid Test-Retire: even when prod deleted -> FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-retire-neg2-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_rn2",
                            base,
                            "chore: seed",
                            {
                                "foo.py": "def legacy():\n    return 1\n",
                                "test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
                            },
                            [],
                            10,
                        ),
                        ("refs/heads/step2", ":10", "test: add replacement", {"test_replacement.py": "def test_new():\n    assert 3 + 3 == 6\n"}, [], 11),
                        ("refs/heads/step3", ":11", "refactor: delete foo.py", {}, ["foo.py"], 12),
                        (
                            "refs/heads/main",
                            ":12",
                            f"test: weaken surviving test_foo.py\n\nTest-Retire: {valid_retire_reason}",
                            {"test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n"},
                            [],
                            13,
                        ),
                    ],
                )
                res_rn2 = evaluate_range(repo, "refs/heads/base_rn2", "refs/heads/main")
                if (
                    res_rn2["ok"]
                    or res_rn2["retired_test_files"] != []
                    or not any(v.startswith("test_assertions_removed:") for v in res_rn2["violations"])
                ):
                    return f"SELFTEST_FAIL retire_neg2_modified_surviving: {res_rn2}"
            return None

        def _s26d() -> str | None:
            # 26d (Negative 3): deleting test_foo.py AND foo.py in SAME commit with valid Test-Retire: -> FAIL.
            with tempfile.TemporaryDirectory(prefix="ratchet-retire-neg3-") as td:
                repo = pathlib.Path(td)
                base = _clone_seed_repo(seed_repo, seed_head, repo)
                _fast_import_commits(
                    repo,
                    [
                        (
                            "refs/heads/base_rn3",
                            base,
                            "chore: seed",
                            {"foo.py": "def legacy():\n    return 1\n", "test_foo.py": "def test_legacy():\n    assert 1 + 1 == 2\n"},
                            [],
                            10,
                        ),
                        ("refs/heads/step2", ":10", "test: add replacement", {"test_replacement.py": "def test_new():\n    assert 3 + 3 == 6\n"}, [], 11),
                        (
                            "refs/heads/main",
                            ":11",
                            f"refactor: delete both in one commit\n\nTest-Retire: {valid_retire_reason}",
                            {},
                            ["foo.py", "test_foo.py"],
                            12,
                        ),
                    ],
                )
                res_rn3 = evaluate_range(repo, "refs/heads/base_rn3", "refs/heads/main")
                if (
                    res_rn3["ok"]
                    or res_rn3["retired_test_files"] != []
                    or not any(v.startswith("tests_modified_with_impl:") for v in res_rn3["violations"])
                    or not any(v.startswith("test_assertions_removed:") for v in res_rn3["violations"])
                ):
                    return f"SELFTEST_FAIL retire_neg3_same_commit: {res_rn3}"
            return None

        cases = [
            _s1,
            _s2,
            _s3,
            _s4,
            _s5,
            _s6,
            _s7,
            _s8,
            _s9,
            _s10,
            _s11,
            _s12,
            _s13,
            _s14,
            _s15,
            _s16,
            _s17,
            _s18,
            *(_make_s19(*args) for args in node_pos_cases),
            _s20,
            *(_make_s21(*args) for args in node_mut_cases),
            _s22,
            _s23,
            _s24,
            *(_make_s25(*args) for args in cfg_neg_cases),
            _s26a,
            _s26b,
            _s26c,
            _s26d,
        ]
        max_workers = min(8, os.cpu_count() or 4)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(fn) for fn in cases]
            errors = [fut.result() for fut in futures]

        for err in errors:
            if err is not None:
                print(err, file=sys.stderr)
                return 1

    print("SELFTEST_OK positive=14 negative=21 mutation=13 opt_out=3")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Test-First Commit Ratchet checker")
    parser.add_argument("--repo", default=".", help="Path to git repository")
    parser.add_argument("--base", help="Base git ref (exclusive)")
    parser.add_argument("--head", default="HEAD", help="Head git ref (inclusive)")
    parser.add_argument("--allow-no-tests", action="store_true", help="Explicit opt-out for impl-only ranges")
    parser.add_argument("--warn", action="store_true", help="Warn on violations and exit 0 (git errors still exit 1)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--selftest", action="store_true", help="Run temp-repo positive/negative self-tests")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()
    if not args.base:
        parser.error("--base is required (unless --selftest)")

    res = evaluate_range(pathlib.Path(args.repo).resolve(), args.base, args.head, allow_no_tests=args.allow_no_tests)
    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        if res["ok"]:
            status = "PASS"
        elif args.warn:
            status = "WARN"
        else:
            status = "FAIL"
        retired_n = len(res.get("retired_test_files") or [])
        retired_part = f" retired={retired_n}" if retired_n > 0 else ""
        print(
            f"TEST_RATCHET {status} commits={res['commits']} "
            f"test_before_impl={res.get('test_commit_before_impl', False)}"
            f"{retired_part} violations={res['violations']}"
        )
    if res["ok"]:
        return 0
    if args.warn and res.get("reason") not in ("git_log_failed", "git_log_parse_failed"):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
