#!/usr/bin/env python3
"""Test-First Commit Ratchet checker (pure Python stdlib).

Checks a git commit range (`--base <ref> --head <ref>`) to verify that when
implementation files change:
  1. Separate test files were introduced/updated in an earlier commit than the
     impl commit (`test_commit_before_impl`), OR a Rust `.rs` impl commit adds
     inline `#[cfg(test)]` / `#[test]` unit tests or assertions inside a real
     inline test block.
  2. Locked test files are NOT modified in the same commit as implementation
     (`tests_modified_with_impl`) or weakened afterwards
     (`test_assertions_removed`, `test_modified_after_impl` when assertion lines
     are removed). Inline Rust test blocks are checked for net assertion removal
     (`test_assertions_removed`) too.
  3. If an impl commit has neither a prior standalone test commit nor inline
     Rust tests, fails with `no_test_first_commit` unless `--allow-no-tests` is
     passed OR every such untested impl commit carries an explicit commit
     trailer `Ratchet-Skip: <reason>` (minimum 12 chars). Note: `Ratchet-Skip`
     can NEVER bypass `test_assertions_removed`, `tests_modified_with_impl`, or
     `test_modified_after_impl`.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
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
# Why: match up to `]` so nested attrs like `#[cfg(all(test, unix))]` do not stop at inner `)`.
RUST_CFG_TEST_RE = re.compile(r"^\s*#\[cfg\([^\]]*\btest\b[^\]]*\)\]")
RUST_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:[\w:]+::)?test\b")
RATCHET_SKIP_RE = re.compile(r"^Ratchet-Skip:\s*(\S.{11,})$", re.MULTILINE)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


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


def _strip_rust_comments_and_strings(
    line: str,
    in_block_comment: bool,
    rust_raw_hashes: int | None = None,
) -> tuple[str, bool, int | None]:
    """Return code-only characters for brace counting (ignores comments, raw/regular strings, char literals)."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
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
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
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
            in_block_comment = True
            i += 2
            continue
        raw_open = _match_rust_raw_open(line, i)
        if raw_open is not None:
            i, rust_raw_hashes = raw_open
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "'":
            # Skip single-char literals like '{', '}', '\'' without confusing lifetimes `'a`.
            if i + 2 < n and line[i + 2] == "'" and nxt != "\\":
                i += 3
                continue
            if i + 3 < n and nxt == "\\" and line[i + 3] == "'":
                i += 4
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment, rust_raw_hashes


def rust_test_line_numbers(source: str) -> set[int]:
    """Return 1-indexed line numbers belonging to `#[cfg(...test...)]` or `#[test]` items."""
    test_lines: set[int] = set()
    in_block_comment = False
    rust_raw_hashes: int | None = None
    pending_attr = False
    in_block = False
    depth = 0

    for lineno, raw in enumerate(source.splitlines(), start=1):
        code, in_block_comment, rust_raw_hashes = _strip_rust_comments_and_strings(
            raw, in_block_comment, rust_raw_hashes
        )
        stripped = code.strip()
        if not in_block and not pending_attr:
            if RUST_CFG_TEST_RE.match(raw) or RUST_TEST_ATTR_RE.match(raw):
                # Ignore lines that were only comments (e.g. `// #[test]`).
                if stripped.startswith("#["):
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

        # Inside an active test module / test fn block.
        test_lines.add(lineno)
        depth += code.count("{") - code.count("}")
        if depth <= 0:
            in_block = False
            depth = 0

    return test_lines


def _parse_diff_lines(diff_text: str) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Parse `git show --unified=0` output into (removed, added) `(lineno, body)` lists."""
    removed: list[tuple[int, str]] = []
    added: list[tuple[int, str]] = []
    old_ln = 0
    new_ln = 0
    in_hunk = False
    for dln in diff_text.splitlines():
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
    parsed: dict[int, tuple[str, list[tuple[int, int]]]] = {}
    state = _ScanState()
    for lineno, raw in enumerate(source.splitlines(), start=1):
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


def git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        timeout=15,
    )


def evaluate_range(
    repo: pathlib.Path,
    base: str,
    head: str,
    allow_no_tests: bool = False,
) -> dict:
    r_log = git(repo, "log", "--reverse", "--format=%H%x09%s", f"{base}..{head}")
    if r_log.returncode != 0:
        return {
            "ok": False,
            "reason": "git_log_failed",
            "detail": (r_log.stderr or r_log.stdout).strip()[:200],
            "violations": ["git_log_failed"],
            "commits": 0,
        }

    commits = [ln for ln in r_log.stdout.splitlines() if ln.strip()]
    violations: list[str] = []
    first_standalone_test_idx: int | None = None
    first_impl_idx: int | None = None
    test_files_seen: list[str] = []
    impl_files_seen: list[str] = []
    inline_rust_test_files: list[str] = []
    ratchet_skipped: list[str] = []
    untested_impl_commits: list[str] = []
    assertions_removed_total = 0

    for idx, entry in enumerate(commits):
        sha = entry.split("\t", 1)[0].strip()
        r_files = git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", sha)
        if r_files.returncode != 0:
            violations.append(f"diff_tree_failed:{sha[:7]}")
            continue
        files = [f.strip() for f in r_files.stdout.splitlines() if f.strip()]
        t_files = [f for f in files if is_test_file(f)]
        i_files = [f for f in files if is_impl_file(f)]

        if i_files and first_impl_idx is None:
            first_impl_idx = idx
        test_files_seen.extend(t_files)
        impl_files_seen.extend(i_files)

        if t_files and i_files:
            violations.append(f"tests_modified_with_impl:{sha[:7]}:{','.join(t_files)}")

        # Track assertions removed/added in standalone test files.
        commit_test_assertions_removed = 0
        commit_test_assertions_added = 0
        r_body_cache: str | None = None

        def get_skip_reason() -> str | None:
            nonlocal r_body_cache
            if r_body_cache is None:
                rb = git(repo, "log", "-1", "--format=%B", sha)
                r_body_cache = rb.stdout if rb.returncode == 0 else ""
            return _extract_ratchet_skip(r_body_cache)

        for tf in t_files:
            tf_ext = pathlib.PurePosixPath(tf.replace("\\", "/")).suffix.lower()
            r_diff = git(repo, "show", "--unified=0", "--format=", sha, "--", tf)
            removed_lines, added_lines = _parse_diff_lines(r_diff.stdout)
            new_code_lines: dict[int, tuple[str, list[tuple[int, int]]]] = {}
            old_code_lines: dict[int, tuple[str, list[tuple[int, int]]]] = {}
            if added_lines:
                r_new = git(repo, "show", f"{sha}:{tf}")
                if r_new.returncode == 0:
                    new_code_lines = _parse_code_lines(r_new.stdout, tf)
            if removed_lines:
                r_old = git(repo, "show", f"{sha}^:{tf}")
                if r_old.returncode == 0:
                    old_code_lines = _parse_code_lines(r_old.stdout, tf)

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
            commit_test_assertions_added += added
            commit_test_assertions_removed += removed
            if removed > added:
                diff_n = removed - added
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{tf}:-{diff_n}")
            elif removed > 0 and first_impl_idx is None and not i_files:
                # Mut E: catch same-count assertion rewrites in standalone test files even with no impl commit.
                if not get_skip_reason():
                    violations.append(f"test_assertions_modified:{sha[:7]}:{tf}:{removed}")

        # Mut B: a comment-only or assertion-less test file edit does NOT satisfy test-first.
        if t_files and commit_test_assertions_added > 0 and first_standalone_test_idx is None:
            first_standalone_test_idx = idx

        # Inspect Rust impl files for inline `#[cfg(test)]` / `#[test]` additions and assertion weakening.
        commit_has_inline_rust_test = False
        for rf in i_files:
            if not rf.lower().endswith(".rs"):
                continue
            r_diff = git(repo, "show", "--unified=0", "--format=", sha, "--", rf)
            removed_lines, added_lines = _parse_diff_lines(r_diff.stdout)
            r_old = git(repo, "show", f"{sha}^:{rf}")
            r_new = git(repo, "show", f"{sha}:{rf}")
            old_test_lines = rust_test_line_numbers(r_old.stdout) if r_old.returncode == 0 else set()
            new_test_lines = rust_test_line_numbers(r_new.stdout) if r_new.returncode == 0 else set()
            old_code_lines = _parse_code_lines(r_old.stdout, rf) if r_old.returncode == 0 else {}
            new_code_lines = _parse_code_lines(r_new.stdout, rf) if r_new.returncode == 0 else {}

            old_asserts = 0
            for ln, body in removed_lines:
                if ln not in old_test_lines:
                    continue
                code, spans = old_code_lines.get(ln) or _fallback_scan(body, rf)
                if _line_has_assertion(code, spans, ".rs"):
                    old_asserts += 1
            new_asserts = 0
            new_tautologies = 0
            for ln, body in added_lines:
                if ln not in new_test_lines:
                    continue
                code, spans = new_code_lines.get(ln) or _fallback_scan(body, rf)
                if not code.strip():
                    continue
                if _line_has_tautology(code, spans, ".rs"):
                    new_tautologies += 1
                    violations.append(f"tautology_assertion:{sha[:7]}:{rf}:{ln}")
                elif _line_has_assertion(code, spans, ".rs"):
                    new_asserts += 1

            total_new_syntax_asserts = new_asserts + new_tautologies
            if old_asserts > total_new_syntax_asserts:
                diff_n = old_asserts - total_new_syntax_asserts
                assertions_removed_total += diff_n
                violations.append(f"test_assertions_removed:{sha[:7]}:{rf}:-{diff_n}")
            elif old_asserts > 0:
                violations.append(f"test_assertions_modified:{sha[:7]}:{rf}:{old_asserts}")

            if new_asserts > 0:
                commit_has_inline_rust_test = True
                inline_rust_test_files.append(rf)

        # Flag standalone test file that removes/rewrites any assertion line after an impl commit.
        # Purely additive test-only commits (0 assertions removed) in a multi-commit push are allowed.
        if (
            t_files
            and first_impl_idx is not None
            and idx > first_impl_idx
            and not i_files
            and commit_test_assertions_removed > 0
        ):
            violations.append(f"test_modified_after_impl:{sha[:7]}:{','.join(t_files)}")

        # Per-commit test coverage check for impl-only commits (without prior standalone test commit).
        if i_files and not t_files and not commit_has_inline_rust_test:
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

    ok = len(violations) == 0
    return {
        "ok": ok,
        "commits": len(commits),
        "test_commit_before_impl": test_before_impl,
        "test_files": sorted(set(test_files_seen)),
        "impl_files": sorted(set(impl_files_seen)),
        "inline_rust_tests": sorted(set(inline_rust_test_files)),
        "ratchet_skipped": ratchet_skipped,
        "untested_impl_commits": untested_impl_commits,
        "assertions_removed": assertions_removed_total,
        "allow_no_tests": allow_no_tests,
        "violations": violations,
    }


def _init_repo(repo: pathlib.Path) -> str:
    git(repo, "init")
    git(repo, "config", "user.name", "Selftest")
    git(repo, "config", "user.email", "selftest@example.invalid")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    git(repo, "add", "README.md")
    git(repo, "commit", "-m", "init")
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def run_selftest() -> int:
    # Scenario 1 (Positive): test committed first, then impl-only commit -> PASS.
    with tempfile.TemporaryDirectory(prefix="ratchet-pos-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_calc.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "test: lock add behavior")
        (repo / "src/calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        git(repo, "add", "src/calc.py")
        git(repo, "commit", "-m", "feat: implement add")
        res_pos = evaluate_range(repo, base, "HEAD")
        if not res_pos["ok"] or not res_pos["test_commit_before_impl"]:
            print(f"SELFTEST_FAIL pos: {res_pos}", file=sys.stderr)
            return 1

    # Scenario 2 (Negative 1): impl modifies locked test file and weakens assertion -> FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-neg1-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_calc.py").write_text(
            "def test_add():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "test: lock add")
        (repo / "src/calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        (repo / "tests/test_calc.py").write_text("def test_add():\n    pass\n", encoding="utf-8")
        git(repo, "add", "src/calc.py", "tests/test_calc.py")
        git(repo, "commit", "-m", "feat: impl weakens locked test")
        res_n1 = evaluate_range(repo, base, "HEAD")
        if res_n1["ok"] or not any(v.startswith("tests_modified_with_impl:") for v in res_n1["violations"]):
            print(f"SELFTEST_FAIL neg1 missing tests_modified_with_impl: {res_n1}", file=sys.stderr)
            return 1
        if not any(v.startswith("test_assertions_removed:") for v in res_n1["violations"]):
            print(f"SELFTEST_FAIL neg1 missing test_assertions_removed: {res_n1}", file=sys.stderr)
            return 1

    # Scenario 3 (Negative 2): impl-only commit with zero test files -> FAIL; opt-out -> PASS.
    with tempfile.TemporaryDirectory(prefix="ratchet-neg2-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/calc.py").write_text("def sub(a, b):\n    return a - b\n", encoding="utf-8")
        git(repo, "add", "src/calc.py")
        git(repo, "commit", "-m", "feat: impl without test")
        res_n2 = evaluate_range(repo, base, "HEAD")
        if res_n2["ok"] or "no_test_first_commit" not in res_n2["violations"]:
            print(f"SELFTEST_FAIL neg2: {res_n2}", file=sys.stderr)
            return 1
        res_opt = evaluate_range(repo, base, "HEAD", allow_no_tests=True)
        if not res_opt["ok"]:
            print(f"SELFTEST_FAIL neg2 opt-out: {res_opt}", file=sys.stderr)
            return 1

    # Scenario 4 (Positive comment cleanup): removing `# assert ...` comment is NOT flagged.
    with tempfile.TemporaryDirectory(prefix="ratchet-cmt-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "tests/test_calc.py").write_text(
            "# assert old comment\ndef test_ok():\n    assert 1 == 1\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "test: init")
        base_cmt = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "tests/test_calc.py").write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
        git(repo, "add", "tests/test_calc.py")
        git(repo, "commit", "-m", "chore: drop comment")
        res_cmt = evaluate_range(repo, base_cmt, "HEAD")
        if res_cmt["assertions_removed"] != 0:
            print(f"SELFTEST_FAIL comment cleanup false positive: {res_cmt}", file=sys.stderr)
            return 1

    # Scenario 5 (Positive inline Rust #[cfg(test)]): impl + new #[test] in same .rs passes.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-pos-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(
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
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: add with inline rust test")
        res_rs = evaluate_range(repo, base, "HEAD")
        if not res_rs["ok"] or "src/lib.rs" not in res_rs["inline_rust_tests"]:
            print(f"SELFTEST_FAIL rs_pos: {res_rs}", file=sys.stderr)
            return 1

    # Scenario 6 (Negative inline Rust weakening): removing assert_eq! in #[cfg(test)] fails closed.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-neg-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn adds() {\n"
            "        assert_eq!(add(1, 2), 3);\n"
            "        assert_eq!(add(2, 2), 4);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: init rust lib")
        base_rs = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "src/lib.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b + 0 }\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn adds() {\n"
            "        assert_eq!(add(1, 2), 3);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "refactor: drop rust assert\n\nRatchet-Skip: refactor attempt")
        res_rs_neg = evaluate_range(repo, base_rs, "HEAD")
        if res_rs_neg["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_rs_neg["violations"]):
            print(f"SELFTEST_FAIL rs_neg (must block even with Ratchet-Skip): {res_rs_neg}", file=sys.stderr)
            return 1

    # Scenario 7 (Mutation comment gaming): `// #[test]` + `// assert!(true)` must NOT count as inline test.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-mut-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(
            "pub fn stub() -> i32 {\n"
            "    // #[test]\n"
            "    // assert!(true);\n"
            "    42\n"
            "}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: fake commented test")
        res_rs_mut = evaluate_range(repo, base, "HEAD")
        if res_rs_mut["ok"] or "no_test_first_commit" not in res_rs_mut["violations"]:
            print(f"SELFTEST_FAIL rs_mut (comment gaming passed): {res_rs_mut}", file=sys.stderr)
            return 1

    # Scenario 8 (Positive docs/config-only commit): `.md` + `.yml` passes with zero tests.
    with tempfile.TemporaryDirectory(prefix="ratchet-docs-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "ENFORCEMENT.md").write_text("# Enforcement\n", encoding="utf-8")
        (repo / ".github/workflows").mkdir(parents=True)
        (repo / ".github/workflows/ci.yml").write_text("name: ci\n", encoding="utf-8")
        git(repo, "add", "ENFORCEMENT.md", ".github/workflows/ci.yml")
        git(repo, "commit", "-m", "docs: update enforcement and ci")
        res_docs = evaluate_range(repo, base, "HEAD")
        if not res_docs["ok"]:
            print(f"SELFTEST_FAIL docs: {res_docs}", file=sys.stderr)
            return 1

    # Scenario 9 (Explicit Ratchet-Skip trailer): waives no_test_first_commit only when reason >= 12 chars.
    with tempfile.TemporaryDirectory(prefix="ratchet-skip-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/clippy.rs").write_text("pub fn f() -> bool { true }\n", encoding="utf-8")
        git(repo, "add", "src/clippy.rs")
        git(repo, "commit", "-m", "chore: lint fix\n\nRatchet-Skip: short skip")
        res_bad_skip = evaluate_range(repo, base, "HEAD")
        if res_bad_skip["ok"] or "no_test_first_commit" not in res_bad_skip["violations"]:
            print(f"SELFTEST_FAIL short Ratchet-Skip must fail: {res_bad_skip}", file=sys.stderr)
            return 1
        git(repo, "commit", "--amend", "-m", "chore: lint fix\n\nRatchet-Skip: clippy cleanup only")
        res_good_skip = evaluate_range(repo, base, "HEAD")
        if not res_good_skip["ok"] or not res_good_skip["ratchet_skipped"]:
            print(f"SELFTEST_FAIL valid Ratchet-Skip failed: {res_good_skip}", file=sys.stderr)
            return 1

    # Scenario 10 (Mutation test-rewrite after impl): additive test passes; same-count rewrite fails.
    with tempfile.TemporaryDirectory(prefix="ratchet-after-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_a.py").write_text("def test_1():\n    assert 1 == 1\n", encoding="utf-8")
        git(repo, "add", "tests/test_a.py")
        git(repo, "commit", "-m", "test: lock 1")
        (repo / "src/a.py").write_text("X = 1\n", encoding="utf-8")
        git(repo, "add", "src/a.py")
        git(repo, "commit", "-m", "feat: impl a")
        (repo / "tests/test_a.py").write_text(
            "def test_1():\n    assert 1 == 1\n\ndef test_2():\n    assert 2 == 2\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_a.py")
        git(repo, "commit", "-m", "test: add test_2")
        res_add = evaluate_range(repo, base, "HEAD")
        if not res_add["ok"]:
            print(f"SELFTEST_FAIL additive test after impl blocked: {res_add}", file=sys.stderr)
            return 1
        (repo / "tests/test_a.py").write_text(
            "def test_1():\n    assert True\n\ndef test_2():\n    assert 2 == 2\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_a.py")
        git(repo, "commit", "-m", "test: silently weaken assert")
        res_rw = evaluate_range(repo, base, "HEAD")
        if res_rw["ok"] or not any(v.startswith("test_modified_after_impl:") for v in res_rw["violations"]):
            print(f"SELFTEST_FAIL assertion rewrite after impl missed: {res_rw}", file=sys.stderr)
            return 1

    # Scenario 11 (Mutation mixed push): inline Rust test must NOT mask a later untested impl commit.
    with tempfile.TemporaryDirectory(prefix="ratchet-mix-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/a.rs").write_text(
            "pub fn a() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(1, 1); } }\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/a.rs")
        git(repo, "commit", "-m", "feat: rust with inline test")
        (repo / "src/b.py").write_text("def b(): return 2\n", encoding="utf-8")
        git(repo, "add", "src/b.py")
        git(repo, "commit", "-m", "feat: untested python impl")
        res_mix = evaluate_range(repo, base, "HEAD")
        if res_mix["ok"] or "no_test_first_commit" not in res_mix["violations"]:
            print(f"SELFTEST_FAIL mixed push masked untested impl: {res_mix}", file=sys.stderr)
            return 1

    # Scenario 12 (Negative empty inline Rust test): #[test] with 0 assertions must FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-empty-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/empty.rs").write_text(
            "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn empty() {} }\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/empty.rs")
        git(repo, "commit", "-m", "feat: empty rust test")
        res_empty = evaluate_range(repo, base, "HEAD")
        if res_empty["ok"] or "no_test_first_commit" not in res_empty["violations"]:
            print(f"SELFTEST_FAIL empty inline rust test must fail: {res_empty}", file=sys.stderr)
            return 1

    # Scenario 13 (Negative inline Rust assertion rewrite): same-count rewrite must FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-rs-rw-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/rw.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/rw.rs")
        git(repo, "commit", "-m", "feat: init")
        base_rw = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "src/rw.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() {\n        assert!(true);\n    }\n}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/rw.rs")
        git(repo, "commit", "-m", "refactor: rewrite rust assert")
        res_rw_rs = evaluate_range(repo, base_rw, "HEAD")
        if res_rw_rs["ok"] or not any(v.startswith("test_assertions_modified:") for v in res_rw_rs["violations"]):
            print(f"SELFTEST_FAIL inline rust assert rewrite must fail: {res_rw_rs}", file=sys.stderr)
            return 1

    # Scenario 14 (Negative Python eval return "FAIL" removal): removing return "FAIL" must FAIL.
    with tempfile.TemporaryDirectory(prefix="ratchet-py-failret-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "tests/test_eval.py").write_text(
            "def check(ok):\n    if not ok:\n        return \"FAIL\", \"bad\"\n    return \"PASS\", \"ok\"\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_eval.py")
        git(repo, "commit", "-m", "test: init eval")
        base_ev = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "tests/test_eval.py").write_text(
            "def check(ok):\n    return \"PASS\", \"ok\"\n",
            encoding="utf-8",
        )
        git(repo, "add", "tests/test_eval.py")
        git(repo, "commit", "-m", "test: drop fail return")
        res_ev = evaluate_range(repo, base_ev, "HEAD")
        if res_ev["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_ev["violations"]):
            print(f"SELFTEST_FAIL removing return FAIL must fail: {res_ev}", file=sys.stderr)
            return 1

    # Scenario 15 (Mut B: comment-only standalone test file must NOT satisfy test-first).
    with tempfile.TemporaryDirectory(prefix="ratchet-mut-b-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "src").mkdir()
        (repo / "tests/test_stub.py").write_text("# comment only placeholder\n", encoding="utf-8")
        git(repo, "add", "tests/test_stub.py")
        git(repo, "commit", "-m", "test: comment only")
        (repo / "src/stub.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        git(repo, "add", "src/stub.py")
        git(repo, "commit", "-m", "feat: impl after comment-only test")
        res_mb = evaluate_range(repo, base, "HEAD")
        if res_mb["ok"] or "no_test_first_commit" not in res_mb["violations"]:
            print(f"SELFTEST_FAIL Mut B comment-only test satisfied test-first: {res_mb}", file=sys.stderr)
            return 1

    # Scenario 16 (Mut E: same-count assertion rewrite in standalone test file with no impl commit).
    with tempfile.TemporaryDirectory(prefix="ratchet-mut-e-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "tests").mkdir()
        (repo / "tests/test_rw.py").write_text("def test_v():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        git(repo, "add", "tests/test_rw.py")
        git(repo, "commit", "-m", "test: init")
        base_me = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "tests/test_rw.py").write_text("def test_v():\n    assert 2 + 2 == 4\n", encoding="utf-8")
        git(repo, "add", "tests/test_rw.py")
        git(repo, "commit", "-m", "test: silent same-count rewrite")
        res_me = evaluate_range(repo, base_me, "HEAD")
        if res_me["ok"] or not any(v.startswith("test_assertions_modified:") for v in res_me["violations"]):
            print(f"SELFTEST_FAIL Mut E standalone rewrite missed: {res_me}", file=sys.stderr)
            return 1
        git(repo, "commit", "--amend", "-m", "test: update spec\n\nRatchet-Skip: spec contract updated")
        res_me_skip = evaluate_range(repo, base_me, "HEAD")
        if not res_me_skip["ok"]:
            print(f"SELFTEST_FAIL Mut E valid Ratchet-Skip blocked: {res_me_skip}", file=sys.stderr)
            return 1

    # Scenario 17 (Tautology assertions: assert!(true) / assert True blocked even with Ratchet-Skip).
    with tempfile.TemporaryDirectory(prefix="ratchet-taut-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/t.rs").write_text(
            "pub fn f() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fake() {\n        assert!(true);\n    }\n}\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/t.rs")
        git(repo, "commit", "-m", "feat: tautology rust\n\nRatchet-Skip: trying to bypass tautology")
        res_tr = evaluate_range(repo, base, "HEAD")
        if res_tr["ok"] or not any(v.startswith("tautology_assertion:") for v in res_tr["violations"]):
            print(f"SELFTEST_FAIL rust tautology missed: {res_tr}", file=sys.stderr)
            return 1
        (repo / "tests").mkdir()
        (repo / "tests/test_t.py").write_text("def test_fake():\n    assert True\n", encoding="utf-8")
        git(repo, "add", "tests/test_t.py")
        git(repo, "commit", "-m", "test: tautology python\n\nRatchet-Skip: trying to bypass tautology")
        res_tp = evaluate_range(repo, base, "HEAD")
        if not any("test_t.py" in v and v.startswith("tautology_assertion:") for v in res_tp["violations"]):
            print(f"SELFTEST_FAIL python tautology missed: {res_tp}", file=sys.stderr)
            return 1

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
        print(f"SELFTEST_FAIL nested cfg(all(test, unix)) helper line 6 missed: {sorted(nested_lines)}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="ratchet-nested-cfg-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text(nested_src, encoding="utf-8")
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "feat: nested cfg test helper")
        base_nc = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "src/lib.rs").write_text(
            nested_src.replace("assert_eq!(f(), 1);", "let _ = f();"),
            encoding="utf-8",
        )
        git(repo, "add", "src/lib.rs")
        git(repo, "commit", "-m", "refactor: drop helper assert")
        res_nc = evaluate_range(repo, base_nc, "HEAD")
        if res_nc["ok"] or not any(v.startswith("test_assertions_removed:") for v in res_nc["violations"]):
            print(f"SELFTEST_FAIL nested cfg helper assert removal missed: {res_nc}", file=sys.stderr)
            return 1

    # Scenario 19 (Positive Node assert/strict in .test.ts/.test.js/.test.mjs/.test.tsx before impl).
    for test_rel, impl_rel, test_body, impl_body in [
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
    ]:
        with tempfile.TemporaryDirectory(prefix="ratchet-node-pos-") as td:
            repo = pathlib.Path(td)
            base = _init_repo(repo)
            (repo / test_rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / impl_rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / test_rel).write_text(test_body, encoding="utf-8")
            git(repo, "add", test_rel)
            git(repo, "commit", "-m", f"test: lock {test_rel}")
            (repo / impl_rel).write_text(impl_body, encoding="utf-8")
            git(repo, "add", impl_rel)
            git(repo, "commit", "-m", f"feat: impl {impl_rel}")
            res_np = evaluate_range(repo, base, "HEAD")
            if not res_np["ok"] or not res_np["test_commit_before_impl"]:
                print(f"SELFTEST_FAIL node_pos {test_rel}: {res_np}", file=sys.stderr)
                return 1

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
            print(f"SELFTEST_FAIL node tautology missed: {taut_stmt}", file=sys.stderr)
            return 1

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
            print(f"SELFTEST_FAIL node tautology false positive: {real_stmt}", file=sys.stderr)
            return 1
        if not _line_has_assertion(code, spans, ".ts"):
            print(f"SELFTEST_FAIL node real assertion missed: {real_stmt}", file=sys.stderr)
            return 1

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
            print(f"SELFTEST_FAIL python tuple/paren tautology FP: {py_stmt}", file=sys.stderr)
            return 1
        if not _line_has_assertion(code, spans, ".py"):
            print(f"SELFTEST_FAIL python tuple/paren assert missed: {py_stmt}", file=sys.stderr)
            return 1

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
            print(f"SELFTEST_FAIL {ext} tautology with comment/ws missed: {stmt!r}", file=sys.stderr)
            return 1

    # Verify Blocker 5 direct scan checks: ++/--, TSX self-closing `/>` after `{expr}`, and `obj.in / 2` never swallow trailing asserts.
    for ext, line in [
        (".ts", "const a = i++ / 2; assert.ok(a > 0); const b = j-- / 2;"),
        (".tsx", "const x = <Icon size={16} />; assert.ok(x); const y = <Icon size={24} />;"),
        (".ts", "const v = obj.in / 2; assert.ok(v > 0); const w = obj?.return / 2;"),
    ]:
        code, spans = _scan_line_code(line, ext)
        if not _line_has_assertion(code, spans, ext):
            print(f"SELFTEST_FAIL regex-division false span swallowed assert ({ext}): {line}", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory(prefix="ratchet-node-taut-") as td:
        repo = pathlib.Path(td)
        base = _init_repo(repo)
        (repo / "test").mkdir()
        (repo / "src").mkdir()
        (repo / "test/fake.test.ts").write_text(
            'import { test } from "node:test";\n'
            'import assert from "node:assert/strict";\n'
            'test("taut", () => {\n'
            "  assert.ok(true);\n"
            "});\n",
            encoding="utf-8",
        )
        git(repo, "add", "test/fake.test.ts")
        git(repo, "commit", "-m", "test: tautology node\n\nRatchet-Skip: trying to bypass node tautology")
        (repo / "src/Widget.tsx").write_text("export const W = 1;\n", encoding="utf-8")
        git(repo, "add", "src/Widget.tsx")
        git(repo, "commit", "-m", "feat: impl after tautology test")
        res_nt = evaluate_range(repo, base, "HEAD")
        if res_nt["ok"] or not any("fake.test.ts" in v and v.startswith("tautology_assertion:") for v in res_nt["violations"]):
            print(f"SELFTEST_FAIL node tautology commit missed: {res_nt}", file=sys.stderr)
            return 1
        if "no_test_first_commit" not in res_nt["violations"]:
            print(f"SELFTEST_FAIL node tautology satisfied test-first: {res_nt}", file=sys.stderr)
            return 1

    # Scenario 21 (Mutations: import-only, comments/block-comments, strings/non-assertions/cross-lang leaks).
    for label, fake_body in [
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
    ]:
        with tempfile.TemporaryDirectory(prefix=f"ratchet-node-mut-{label}-") as td:
            repo = pathlib.Path(td)
            base = _init_repo(repo)
            (repo / "test").mkdir()
            (repo / "src").mkdir()
            (repo / "test/mut.test.ts").write_text(fake_body, encoding="utf-8")
            git(repo, "add", "test/mut.test.ts")
            git(repo, "commit", "-m", f"test: fake {label}")
            (repo / "src/App.tsx").write_text("export const App = () => null;\n", encoding="utf-8")
            git(repo, "add", "src/App.tsx")
            git(repo, "commit", "-m", "feat: impl after fake node test")
            res_nm = evaluate_range(repo, base, "HEAD")
            if res_nm["ok"] or res_nm["violations"] != ["no_test_first_commit"]:
                print(f"SELFTEST_FAIL node mutation {label} unexpected violations: {res_nm}", file=sys.stderr)
                return 1

    # Scenario 22 (Mutation: removing or weakening a Node assertion to a tautology fails closed; comment cleanup passes).
    with tempfile.TemporaryDirectory(prefix="ratchet-node-weaken-") as td:
        repo = pathlib.Path(td)
        _init_repo(repo)
        (repo / "test").mkdir()
        (repo / "test/calc.test.ts").write_text(
            'import assert from "node:assert/strict";\n'
            "// assert.ok(oldComment);\n"
            "assert.strictEqual(add(1, 2), 3);\n"
            "assert.ok(add(2, 2) === 4);\n",
            encoding="utf-8",
        )
        git(repo, "add", "test/calc.test.ts")
        git(repo, "commit", "-m", "test: init node calc")
        base_nc2 = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "test/calc.test.ts").write_text(
            'import assert from "node:assert/strict";\n'
            "assert.strictEqual(add(1, 2), 3);\n"
            "assert.ok(add(2, 2) === 4);\n",
            encoding="utf-8",
        )
        git(repo, "add", "test/calc.test.ts")
        git(repo, "commit", "-m", "chore: drop commented node assert")
        res_ncmt = evaluate_range(repo, base_nc2, "HEAD")
        if not res_ncmt["ok"] or res_ncmt["assertions_removed"] != 0:
            print(f"SELFTEST_FAIL node comment cleanup false positive: {res_ncmt}", file=sys.stderr)
            return 1

        base_nw = git(repo, "rev-parse", "HEAD").stdout.strip()
        (repo / "test/calc.test.ts").write_text(
            'import assert from "node:assert/strict";\n'
            "assert.strictEqual(add(1, 2), 3);\n"
            "assert.ok(true);\n",
            encoding="utf-8",
        )
        git(repo, "add", "test/calc.test.ts")
        git(repo, "commit", "-m", "test: weaken node assert\n\nRatchet-Skip: attempting weaken bypass")
        res_nw = evaluate_range(repo, base_nw, "HEAD")
        if res_nw["ok"] or not any(v.startswith("tautology_assertion:") for v in res_nw["violations"]):
            print(f"SELFTEST_FAIL node weaken to tautology missed tautology: {res_nw}", file=sys.stderr)
            return 1
        if not any(v.startswith("test_assertions_removed:") for v in res_nw["violations"]):
            print(f"SELFTEST_FAIL node weaken to tautology missed removal: {res_nw}", file=sys.stderr)
            return 1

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
            print(f"SELFTEST_FAIL rust raw string tautology FP on L{ln}: {code!r}", file=sys.stderr)
            return 1
    rs_assert_lines = [ln for ln, (code, spans) in rs_parsed.items() if _line_has_assertion(code, spans, ".rs")]
    if rs_assert_lines != [10, 11]:
        print(f"SELFTEST_FAIL rust raw string assert lines expected [10, 11], got {rs_assert_lines}", file=sys.stderr)
        return 1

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
        print(f"SELFTEST_FAIL rust raw string broke inline cfg(test) brace tracking: {sorted(rust_test_line_numbers(rs_inline_raw))}", file=sys.stderr)
        return 1

    go_raw_src = "package p\nconst s = `\nassert(true)\n`;\n"
    go_parsed = _parse_code_lines(go_raw_src, "p_test.go")
    if any(_line_has_assertion(c, sp, ".go") or _line_has_tautology(c, sp, ".go") for c, sp in go_parsed.values()):
        print(f"SELFTEST_FAIL go multi-line raw string false match: {go_parsed}", file=sys.stderr)
        return 1

    print("SELFTEST_OK positive=10 negative=8 mutation=10 opt_out=3")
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
        print(f"TEST_RATCHET {status} commits={res['commits']} test_before_impl={res.get('test_commit_before_impl', False)} violations={res['violations']}")
    if res["ok"]:
        return 0
    if args.warn and res.get("reason") != "git_log_failed":
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
