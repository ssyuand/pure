#!/usr/bin/env python3
"""Minimal stdlib-only output linter for AGENTS.md §1 style rules."""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

# Canonical forbidden terms by category (AGENTS.md §1, EN + zh-TW).
RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sycophancy", (
        "Great question", "You're absolutely right",
        "Let me know if you need anything",
        "一針見血", "好主意", "你說得對", "說得太對",
    )),
    ("hype", ("絕殺", "剛需", "護城河")),
    ("absolute", ("100%", "zero side effects", "零副作用", "永不", "徹底")),
    ("rest_reminder", ("早點休息", "去睡", "記得休息", "先去休息")),
)

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,})")
_TABLE_DELIM_RE = re.compile(
    r"^\s*(?:"
    r"\|\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?"
    r"|"
    r"\|\s*:?-{2,}:?\s*\|"
    r"|"
    r":?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+"
    r")\s*$"
)


def _compile_rule(term: str) -> re.Pattern[str]:
    if term.isascii():
        escaped = re.escape(term).replace(r"'", r"['\u2019]")
        # ASCII-only boundaries so mixed CJK/English prose still matches.
        return re.compile(rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])", re.IGNORECASE)
    return re.compile(re.escape(term))


COMPILED_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (category, term, _compile_rule(term))
    for category, terms in RULES
    for term in terms
)


def _strip_inline_code(line: str) -> str:
    """Replace inline backtick spans with spaces to preserve positions."""
    out: list[str] = []
    i, n = 0, len(line)
    while i < n:
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        j = i
        while j < n and line[j] == "`":
            j += 1
        tick_len = j - i
        close = line.find("`" * tick_len, j)
        while close != -1:
            after = close + tick_len
            if after < n and line[after] == "`":
                while after < n and line[after] == "`":
                    after += 1
                close = line.find("`" * tick_len, after)
                continue
            break
        if close == -1:
            out.append(line[i:j])
            i = j
        else:
            out.append(" " * (close + tick_len - i))
            i = close + tick_len
    return "".join(out)


def strip_code(text: str) -> list[str]:
    """Strip fenced ``` blocks and inline backtick spans, keeping 1:1 lines."""
    result: list[str] = []
    fence_len = 0
    for line in text.splitlines():
        if fence_len:
            stripped = line.lstrip(" ")
            if len(line) - len(stripped) <= 3:
                run = len(stripped) - len(stripped.lstrip("`"))
                if run >= fence_len and stripped[run:].strip() == "":
                    fence_len = 0
            result.append("")
            continue
        m = _FENCE_OPEN_RE.match(line)
        if m and "`" not in line[m.end():]:
            fence_len = len(m.group(1))
            result.append("")
            continue
        result.append(_strip_inline_code(line))
    return result


def lint_text(text: str, path: str) -> list[str]:
    """Return violations formatted as path:line:category:term."""
    hits: list[str] = []
    prev_cleaned = ""
    for lineno, cleaned in enumerate(strip_code(text), start=1):
        if not cleaned.strip():
            prev_cleaned = ""
            continue
        if prev_cleaned and "|" in prev_cleaned.replace("||", "") and _TABLE_DELIM_RE.match(cleaned):
            hits.append(f"{path}:{lineno}:markdown_table:pipe table")
        for category, term, pattern in COMPILED_RULES:
            if pattern.search(cleaned):
                hits.append(f"{path}:{lineno}:{category}:{term}")
        prev_cleaned = cleaned
    return hits


def run_files(paths: list[str], quiet: bool = False) -> int:
    hits: list[str] = []
    for path in (paths or ["-"]):
        try:
            text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"reply-lint: {path}: {exc}", file=sys.stderr)
            return 2
        hits.extend(lint_text(text, path))
    if not quiet:
        for hit in hits:
            print(hit)
    return 1 if hits else 0


def run_selftest() -> int:
    clean = (
        "Root cause is a missing timeout in the retry loop.\n"
        "Verified with unit tests (12 passed, 0 failed).\n"
        "根因是重試迴圈缺少逾時上限，已補上單元測試確認可重現並修正。\n"
        "僅在單元測試環境驗證，未在正式環境壓測。\n"
        "Logical OR example: if a || b then fallback.\n"
    )
    quoted = (
        "Bad examples in docs:\n"
        "Avoid `Great question`, ``You're absolutely right``, `絕殺`, and `100%`.\n"
        "Avoid `早點休息`, `去睡`, `記得休息`, `先去休息`, and `| a | b |`.\n"
        "```markdown\n"
        "Great question! 好主意，這真的是剛需護城河。\n"
        "zero side effects, 零副作用, 永不失敗, 徹底解決。\n"
        "Let me know if you need anything!\n"
        "早點休息，先去睡吧，記得休息。\n"
        "| col1 | col2 |\n"
        "| --- | --- |\n"
        "| val1 | val2 |\n"
        "```\n"
        "````text\n"
        "```python\n"
        "print('一針見血 你說得對 說得太對 100%')\n"
        "```\n"
        "````\n"
        "After fences, output stayed clean (up to 2100% peak ratio ignored).\n"
    )
    bad = (
        "Line one is clean.\n"
        "great question! Let's review.\n"
        "這是護城河等級的剛需。\n"
        "Patch has zero side effects and reaches 100% coverage.\n"
        "一針見血，好主意，你說得對。\n"
        "弄完了，你早點休息吧。\n"
        "| 項目 | 狀態 |\n"
        "| --- | --- |\n"
        "| A | OK |\n"
    )
    expected_bad = [
        "bad.md:2:sycophancy:Great question",
        "bad.md:3:hype:剛需",
        "bad.md:3:hype:護城河",
        "bad.md:4:absolute:100%",
        "bad.md:4:absolute:zero side effects",
        "bad.md:5:sycophancy:一針見血",
        "bad.md:5:sycophancy:好主意",
        "bad.md:5:sycophancy:你說得對",
        "bad.md:6:rest_reminder:早點休息",
        "bad.md:8:markdown_table:pipe table",
    ]
    assert lint_text(clean, "clean.md") == [], "clean sample failed"
    assert lint_text(quoted, "quoted.md") == [], "quoted exclusion failed"
    assert lint_text("a || b\n--- | ---\n", "or.md") == [], "logical OR false positive"
    assert lint_text("`| a | b |`\n| --- | --- |\n", "inline_tbl.md") == [], "inline code table false positive"
    got_bad = lint_text(bad, "bad.md")
    assert got_bad == expected_bad, f"mismatch:\ngot={got_bad}\nexp={expected_bad}"

    extra = (
        "You're absolutely right. Let me know if you need anything. "
        "說得太對 絕殺 零副作用 永不 徹底 去睡 記得休息 先去休息\n"
    )
    extra_hits = lint_text(extra, "extra.md")
    covered = {
        h.split(":", 3)[3]
        for h in got_bad + extra_hits
        if h.split(":", 3)[2] != "markdown_table"
    }
    all_terms = {term for _, terms in RULES for term in terms}
    assert covered == all_terms, f"uncovered terms: {all_terms - covered}"

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md") as f_ok, \
         tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md") as f_bad:
        f_ok.write(clean + quoted); f_ok.flush()
        f_bad.write(bad); f_bad.flush()
        assert run_files([f_ok.name], quiet=True) == 0, "file positive exit != 0"
        assert run_files([f_bad.name], quiet=True) == 1, "file negative exit != 1"

    print(f"SELFTEST_OK positive=4 negative={len(got_bad) + len(extra_hits)} cli_files=2")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Lint agent replies for sycophancy, hype, and unproven absolutes (AGENTS.md §1)."
    )
    parser.add_argument("paths", nargs="*", help="Files to lint, or '-' for stdin (default: stdin).")
    parser.add_argument("--selftest", action="store_true", help="Run built-in positive/negative checks.")
    args = parser.parse_args(argv)
    return run_selftest() if args.selftest else run_files(args.paths)


if __name__ == "__main__":
    raise SystemExit(main())
