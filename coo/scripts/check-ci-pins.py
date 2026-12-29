#!/usr/bin/env python3
"""Verify reproducible pinning in .github/workflows/*.yml (stdlib Python only).

Enforces:
  - External `uses:` actions pinned to lowercase 40-hex commit SHAs
    (local `./...` exempted; `docker://...` requires `@sha256:<64-hex>`).
  - No mutable `*-latest` runner labels in `runs-on:`.
  - `dtolnay/rust-toolchain` specifies an explicit semver `with.toolchain` (X.Y.Z).
  - `actions/setup-python` specifies an explicit `with.python-version` (X.Y or X.Y.Z).
  - `cargo test` / `cargo clippy` / `cargo build` commands include `--locked`
    before any `--` separator.
  - Fail-closed if `.github/workflows/` is missing or contains no workflow files.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import shlex
import sys
import tempfile
from typing import NamedTuple

SHA40_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
LATEST_RUNNER_RE = re.compile(r"(?:^|-)latest(?:-|$)", re.IGNORECASE)
SEMVER_3_RE = re.compile(r"^\d+\.\d+\.\d+$")
PYVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
CARGO_SUBCOMMANDS = frozenset({"test", "clippy", "build"})
CARGO_VALUE_FLAGS = frozenset({
    "-C",
    "-Z",
    "--color",
    "--config",
    "--explain",
    "--manifest-path",
    "--target-dir",
})
SHELL_WRAPPERS = frozenset({"env", "sudo", "command", "exec", "time"})
SHELL_PREFIX_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "!", "{", "("})
BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-]?\d+|\d+[+-]?|[+-]?)$")


class Violation(NamedTuple):
    filename: str
    line: int
    rule: str
    message: str

    def format(self) -> str:
        return f"{self.filename}:{self.line}: {self.rule}: {self.message}"


def _strip_yaml_comment(text: str) -> str:
    """Strip an unquoted YAML `# ...` comment."""
    in_quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if in_quote:
            if ch == "\\" and in_quote == '"' and i + 1 < len(text):
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        elif ch in ("'", '"'):
            in_quote = ch
        elif ch == "#" and (i == 0 or text[i - 1].isspace()):
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _unquote(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _strip_shell_comment(line: str) -> str:
    in_quote: str | None = None
    i = 0
    while i < len(line):
        ch = line[i]
        if in_quote:
            if ch == "\\" and in_quote == '"' and i + 1 < len(line):
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        elif ch == "\\" and i + 1 < len(line):
            i += 2
            continue
        elif ch in ("'", '"'):
            in_quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_shell_commands(script_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Join line continuations, strip comments, and split chained commands."""
    joined: list[tuple[int, str]] = []
    buf = ""
    start_line = 0
    for lineno, raw in script_lines:
        cleaned = _strip_shell_comment(raw).strip()
        if not cleaned:
            if buf:
                joined.append((start_line, buf))
                buf = ""
            continue
        if not buf:
            start_line = lineno
        if cleaned.endswith("\\"):
            buf += cleaned[:-1] + " "
        else:
            buf += cleaned
            joined.append((start_line, buf))
            buf = ""
    if buf:
        joined.append((start_line, buf))

    commands: list[tuple[int, str]] = []
    for lineno, cmd in joined:
        in_quote: str | None = None
        cur: list[str] = []
        i = 0
        n = len(cmd)
        while i < n:
            ch = cmd[i]
            nxt = cmd[i + 1] if i + 1 < n else ""
            if in_quote:
                cur.append(ch)
                if ch == "\\" and in_quote == '"' and i + 1 < n:
                    cur.append(nxt)
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                cur.append(ch)
                cur.append(nxt)
                i += 2
                continue
            if ch in ("'", '"'):
                in_quote = ch
                cur.append(ch)
                i += 1
                continue
            if (ch == "&" and nxt == "&") or (ch == "|" and nxt == "|"):
                seg = "".join(cur).strip()
                if seg:
                    commands.append((lineno, seg))
                cur = []
                i += 2
                continue
            if ch in (";", "|"):
                seg = "".join(cur).strip()
                if seg:
                    commands.append((lineno, seg))
                cur = []
                i += 1
                continue
            cur.append(ch)
            i += 1
        seg = "".join(cur).strip()
        if seg:
            commands.append((lineno, seg))
    return commands


def _check_cargo_script(
    script_lines: list[tuple[int, str]], filename: str, out: list[Violation]
) -> None:
    for lineno, seg in _split_shell_commands(script_lines):
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            stripped_prefix = tok.lstrip("({")
            if stripped_prefix != tok:
                if not stripped_prefix:
                    idx += 1
                    continue
                tokens[idx] = stripped_prefix
                tok = stripped_prefix
            if ENV_ASSIGN_RE.match(tok) or tok in SHELL_WRAPPERS or tok in SHELL_PREFIX_KEYWORDS:
                idx += 1
                continue
            break
        if idx >= len(tokens):
            continue
        exe = tokens[idx].rsplit("/", 1)[-1]
        if exe != "cargo":
            continue
        idx += 1
        subcmd: str | None = None
        cargo_args: list[str] = []
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                break
            tok_stripped = tok.rstrip(")}")
            if subcmd is None:
                if tok_stripped.startswith("+"):
                    idx += 1
                    continue
                if tok_stripped in CARGO_VALUE_FLAGS:
                    cargo_args.append(tok_stripped)
                    idx += 2
                    continue
                if tok_stripped.startswith("-"):
                    cargo_args.append(tok_stripped)
                    idx += 1
                    continue
                subcmd = tok_stripped
                idx += 1
                continue
            cargo_args.append(tok_stripped)
            idx += 1
        if subcmd not in CARGO_SUBCOMMANDS:
            continue
        if "--locked" not in cargo_args:
            out.append(
                Violation(
                    filename,
                    lineno,
                    "missing-cargo-locked",
                    f"`cargo {subcmd}` missing --locked: {seg}",
                )
            )


def _check_uses(ref: str, lineno: int, filename: str, out: list[Violation]) -> str:
    """Validate a `uses:` reference and return its repo name (lowercased)."""
    clean = _unquote(_strip_yaml_comment(ref))
    if clean.startswith("./"):
        return clean
    if clean.startswith("docker://"):
        if not DOCKER_PIN_RE.match(clean):
            out.append(
                Violation(
                    filename,
                    lineno,
                    "unpinned-docker",
                    f"docker action not pinned by sha256 digest: {clean}",
                )
            )
        return clean
    if not SHA40_RE.match(clean):
        out.append(
            Violation(
                filename,
                lineno,
                "unpinned-action",
                f"action not pinned to lowercase 40-hex commit SHA: {clean}",
            )
        )
    return clean.split("@", 1)[0].lower()


def _check_runner_label(label: str, lineno: int, filename: str, out: list[Violation]) -> None:
    clean = _unquote(_strip_yaml_comment(label))
    if not clean or clean.startswith("${{"):
        return
    if LATEST_RUNNER_RE.search(clean):
        out.append(
            Violation(
                filename,
                lineno,
                "mutable-runner",
                f"mutable *-latest runner image: {clean}",
            )
        )


def _finalize_step(step: dict | None, filename: str, out: list[Violation]) -> None:
    if not step:
        return
    repo = step.get("repo", "")
    line = step.get("line", 0)
    inputs: dict[str, str] = step.get("with", {})
    if repo == "dtolnay/rust-toolchain":
        tc = inputs.get("toolchain", "")
        if not SEMVER_3_RE.match(tc):
            out.append(
                Violation(
                    filename,
                    line,
                    "unpinned-rust-toolchain",
                    f"dtolnay/rust-toolchain requires exact semver X.Y.Z toolchain (got {tc!r})",
                )
            )
    elif repo == "actions/setup-python":
        py = inputs.get("python-version", "")
        if not PYVER_RE.match(py):
            out.append(
                Violation(
                    filename,
                    line,
                    "unpinned-python-version",
                    f"actions/setup-python requires explicit python-version X.Y[.Z] (got {py!r})",
                )
            )


def _flush_run_block(
    run_block_lines: list[tuple[int, str]],
    folded: bool,
    filename: str,
    out: list[Violation],
) -> None:
    if not run_block_lines:
        return
    if not folded:
        _check_cargo_script([(ln, txt) for ln, txt in run_block_lines if txt], filename, out)
        return
    paragraphs: list[tuple[int, str]] = []
    cur_start = 0
    cur_parts: list[str] = []
    for ln, txt in run_block_lines:
        if not txt or txt.startswith("#"):
            if cur_parts:
                paragraphs.append((cur_start, " ".join(cur_parts)))
                cur_parts = []
            continue
        if not cur_parts:
            cur_start = ln
        cur_parts.append(txt)
    if cur_parts:
        paragraphs.append((cur_start, " ".join(cur_parts)))
    _check_cargo_script(paragraphs, filename, out)


def check_workflow_text(text: str, filename: str = "ci.yml") -> list[Violation]:
    out: list[Violation] = []
    lines = text.splitlines()

    run_block_indent: int | None = None
    run_block_folded = False
    run_block_lines: list[tuple[int, str]] = []

    runs_on_list_indent: int | None = None
    step: dict | None = None
    in_with_indent: int | None = None

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))

        if run_block_indent is not None:
            if not stripped or indent > run_block_indent:
                run_block_lines.append((lineno, stripped))
                continue
            _flush_run_block(run_block_lines, run_block_folded, filename, out)
            run_block_indent = None
            run_block_folded = False
            run_block_lines = []

        if not stripped or stripped.startswith("#"):
            continue

        if runs_on_list_indent is not None:
            if indent >= runs_on_list_indent and stripped.startswith("- "):
                _check_runner_label(stripped[2:], lineno, filename, out)
                continue
            runs_on_list_indent = None

        if step is not None and indent <= step["indent"]:
            _finalize_step(step, filename, out)
            step = None
            in_with_indent = None

        if in_with_indent is not None and indent <= in_with_indent:
            in_with_indent = None

        if stripped.startswith("- "):
            # New list item (potential step entry).
            if step is not None:
                _finalize_step(step, filename, out)
                in_with_indent = None
            dash_ws = re.match(r"^- +", raw[indent:])
            key_indent = indent + (len(dash_ws.group(0)) if dash_ws else 2)
            step = {"indent": indent, "repo": "", "line": lineno, "with": {}}
            content = raw[key_indent:].strip()
        else:
            key_indent = indent
            content = stripped

        content_nocomment = _strip_yaml_comment(content)
        if not content_nocomment or ":" not in content_nocomment:
            continue
        key, _, rest = content_nocomment.partition(":")
        key = key.strip()
        val = rest.strip()

        if step is not None and in_with_indent is not None and key_indent > in_with_indent:
            step["with"][key] = _unquote(val)
            continue

        if key == "uses":
            repo = _check_uses(val, lineno, filename, out)
            if step is not None:
                step["repo"] = repo
                step["line"] = lineno
        elif key == "with" and step is not None and not val:
            in_with_indent = key_indent
        elif key == "runs-on":
            if not val:
                runs_on_list_indent = key_indent
            elif val.startswith("[") and val.endswith("]"):
                for item in val[1:-1].split(","):
                    _check_runner_label(item, lineno, filename, out)
            else:
                _check_runner_label(val, lineno, filename, out)
        elif key == "run":
            if BLOCK_SCALAR_RE.match(val):
                run_block_indent = key_indent
                run_block_folded = val.startswith(">")
                run_block_lines = []
            elif val:
                _check_cargo_script([(lineno, _unquote(val))], filename, out)

    if run_block_indent is not None:
        _flush_run_block(run_block_lines, run_block_folded, filename, out)
    _finalize_step(step, filename, out)
    return out


def check_repo(repo_root: pathlib.Path) -> list[Violation]:
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return [Violation(".github/workflows", 0, "no-workflows", "workflows directory missing")]
    wf_files = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
    if not wf_files:
        return [Violation(".github/workflows", 0, "no-workflows", "no workflow files found")]
    violations: list[Violation] = []
    for wf in wf_files:
        rel = str(wf.relative_to(repo_root))
        violations.extend(check_workflow_text(wf.read_text(encoding="utf-8"), rel))
    return violations


def _selftest() -> int:
    good = (
        "jobs:\n"
        "  linux:\n"
        "    runs-on: ubuntu-26.04\n"
        "    steps:\n"
        "      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0\n"
        "      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # v1\n"
        "        with:\n"
        '          toolchain: "1.93.1"\n'
        "      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0\n"
        "        with:\n"
        '          python-version: "3.14"\n'
        "      - run: |\n"
        "          # cargo test --workspace\n"
        "          cargo test --offline --locked --workspace\n"
        "          cargo clippy --offline --locked --workspace -- -D warnings\n"
        "          cargo build --offline --locked --release\n"
    )
    cases = [
        ("good", good, None),
        ("tag", good.replace("d23441a48e516b6c34aea4fa41551a30e30af803", "v6"), "unpinned-action"),
        ("runner", good.replace("ubuntu-26.04", "ubuntu-latest"), "mutable-runner"),
        ("rust", good.replace('"1.93.1"', "stable"), "unpinned-rust-toolchain"),
        ("python", good.replace('"3.14"', '"3.x"'), "unpinned-python-version"),
        ("cargo", good.replace("--locked --workspace", "--workspace", 1), "missing-cargo-locked"),
        ("docker", good + "      - uses: docker://alpine:latest\n", "unpinned-docker"),
    ]
    for name, wf, expected_rule in cases:
        rules = [v.rule for v in check_workflow_text(wf, f"{name}.yml")]
        if expected_rule is None and rules:
            print(f"CI_PINS_SELFTEST FAIL case={name} unexpected={rules}")
            return 1
        if expected_rule is not None and expected_rule not in rules:
            print(f"CI_PINS_SELFTEST FAIL case={name} expected={expected_rule} got={rules}")
            return 1
    with tempfile.TemporaryDirectory() as tmp:
        empty_rules = [v.rule for v in check_repo(pathlib.Path(tmp))]
        if "no-workflows" not in empty_rules:
            print(f"CI_PINS_SELFTEST FAIL case=empty expected=no-workflows got={empty_rules}")
            return 1
    print(f"CI_PINS_SELFTEST PASS cases={len(cases) + 1}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify reproducible GitHub Actions CI pins")
    parser.add_argument("--repo", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument("--check", action="store_true", help="Check repository workflows (default)")
    parser.add_argument("--selftest", action="store_true", help="Run built-in positive/negative self-tests")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    violations = check_repo(args.repo)
    if violations:
        for v in violations:
            print(v.format())
        print(f"CI_PINS FAIL violations={len(violations)}")
        return 1
    wf_dir = args.repo / ".github" / "workflows"
    count = len(list(wf_dir.glob("*.yml"))) + len(list(wf_dir.glob("*.yaml")))
    print(f"CI_PINS PASS workflows={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
