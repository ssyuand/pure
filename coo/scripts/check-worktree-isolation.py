#!/usr/bin/env python3
"""Worktree isolation guard & deterministic test-env allocator (zero-dep stdlib).

Prevents parallel linked git worktrees from colliding on live state dirs, ports,
or channels:
  - `detect`: reports whether `--repo` is a linked git worktree.
  - `print-env`: emits deterministic isolated temp state/data dirs & port per worktree.
  - `scan`: lints test/eval files for unguarded live state/port references.
  - `--selftest`: runs positive, negative, and opt-out checks in temp repos.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

LIVE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "live_chief_discord_dir",
        re.compile(
            r"(?:~|\$HOME|/home/[^/\s'\"]+)/\.local/share/chief-discord"
            r"|Path\.home\(\)\s*/\s*['\"]\.local/share/chief-discord"
        ),
        "fix=use PURE_TEST_DATA_DIR or tempfile instead of live chief-discord dir",
    ),
    (
        "live_chief_dir",
        re.compile(r"(?:~|\$HOME|/home/[^/\s'\"]+)/\.local/share/chief(?!(?:-discord|/discord|\w))"),
        "fix=use PURE_TEST_STATE_DIR or tempfile instead of live chief dir",
    ),
    (
        "live_pure_state_dir",
        re.compile(r"(?:~|\$HOME|/home/[^/\s'\"]+)/\.local/state/(?:pure|tmux-ai)\b"),
        "fix=use PURE_TEST_STATE_DIR or tempfile instead of live state dir",
    ),
    (
        "live_pure_config_dir",
        re.compile(r"(?:~|\$HOME|/home/[^/\s'\"]+)/\.config/pure\b"),
        "fix=use isolated temp config dir instead of ~/.config/pure",
    ),
    (
        "live_prod_port",
        re.compile(r"(?:(?:localhost|127\.0\.0\.1|0\.0\.0\.0):(?:8445|8447|8446|8428|36591)\b|(?<!\w):(?:36591|8446|8428)\b)"),
        "fix=use PURE_TEST_PORT or ephemeral port 0 instead of hardcoded live port",
    ),
    (
        "live_discord_webhook",
        re.compile(r"https://discord(?:app)?\.com/api/webhooks/\d+/"),
        "fix=use local mock HTTP server or fixture instead of live Discord webhook",
    ),
]

TEST_FILE_SUFFIXES = (".py", ".rs", ".sh", ".js", ".ts")
SKIP_FILENAMES = {"check-worktree-isolation.py", "ops-eval.py"}


def git_rev_parse(repo: pathlib.Path, flag: str) -> str | None:
    r = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", flag],
        text=True,
        capture_output=True,
        timeout=10,
    )
    if r.returncode != 0:
        return None
    return r.stdout.strip()


def is_linked_worktree(repo: pathlib.Path) -> tuple[bool, str, str]:
    gd_raw = git_rev_parse(repo, "--git-dir")
    gcd_raw = git_rev_parse(repo, "--git-common-dir")
    if not gd_raw or not gcd_raw:
        return False, "", ""
    gd = pathlib.Path(gd_raw)
    gcd = pathlib.Path(gcd_raw)
    if not gd.is_absolute():
        gd = (repo / gd).resolve()
    else:
        gd = gd.resolve()
    if not gcd.is_absolute():
        gcd = (repo / gcd).resolve()
    else:
        gcd = gcd.resolve()
    return gd != gcd, str(gd), str(gcd)


def derive_env(repo: pathlib.Path, tmp_root: str | None = None) -> dict[str, str | int]:
    resolved = str(repo.resolve())
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()
    wt_id = digest[:8]
    base_tmp = pathlib.Path(tmp_root or os.environ.get("TMPDIR") or tempfile.gettempdir())
    root = base_tmp / f"pure-wt-{wt_id}"
    port = 20000 + (int(digest[:8], 16) % 20000)
    return {
        "PURE_WORKTREE_ID": wt_id,
        "PURE_TEST_STATE_DIR": str(root / "state"),
        "PURE_TEST_DATA_DIR": str(root / "data"),
        "PURE_TEST_PORT": port,
    }


def is_candidate_test_file(rel: pathlib.PurePosixPath) -> bool:
    if rel.name in SKIP_FILENAMES:
        return False
    if rel.suffix.lower() not in TEST_FILE_SUFFIXES:
        return False
    parts = set(rel.parts[:-1])
    if parts & {"tests", "__tests__", "evals"}:
        return True
    name = rel.name.lower()
    return name.startswith("test_") or name.endswith(("_test.py", "_test.rs", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))


# Use [^\]]* so nested cfg predicates like #[cfg(all(test, unix))] match properly.
RUST_CFG_TEST_RE = re.compile(r"^\s*#\[cfg\([^\]]*\btest\b[^\]]*\)\]")
RUST_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:[\w:]+::)?test\b")


def _strip_rust_comments_and_strings(line: str, in_block_comment: bool) -> tuple[str, bool]:
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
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
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "'":
            if i + 2 < n and line[i + 2] == "'" and nxt != "\\":
                i += 3
                continue
            if i + 3 < n and nxt == "\\" and line[i + 3] == "'":
                i += 4
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def rust_test_line_numbers(source: str) -> set[int]:
    """Return 1-indexed line numbers inside `#[cfg(...test...)]` or `#[test]` items."""
    test_lines: set[int] = set()
    in_block_comment = False
    pending_attr = False
    in_block = False
    depth = 0
    for lineno, raw in enumerate(source.splitlines(), start=1):
        code, in_block_comment = _strip_rust_comments_and_strings(raw, in_block_comment)
        stripped = code.strip()
        if not in_block and not pending_attr:
            if RUST_CFG_TEST_RE.match(raw) or RUST_TEST_ATTR_RE.match(raw):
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
        test_lines.add(lineno)
        depth += code.count("{") - code.count("}")
        if depth <= 0:
            in_block = False
            depth = 0
    return test_lines


def scan_files(files: list[pathlib.Path], root: pathlib.Path) -> list[dict]:
    findings: list[dict] = []
    for f in files:
        if not f.is_file():
            continue
        try:
            txt = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        try:
            disp = str(f.resolve().relative_to(root.resolve()))
        except ValueError:
            disp = str(f)
        # For inline Rust tests (outside dedicated test files), scan only #[cfg(test)] / #[test] lines.
        rel_posix = pathlib.PurePosixPath(disp)
        only_lines: set[int] | None = None
        if f.suffix.lower() == ".rs" and not is_candidate_test_file(rel_posix):
            only_lines = rust_test_line_numbers(txt)
            if not only_lines:
                continue
        for lineno, line in enumerate(txt.splitlines(), 1):
            if only_lines is not None and lineno not in only_lines:
                continue
            if "isolation-ok" in line:
                continue
            for rule, rx, fix in LIVE_PATTERNS:
                if rx.search(line):
                    findings.append({
                        "file": disp,
                        "line": lineno,
                        "rule": rule,
                        "fix": fix,
                    })
    return findings


def discover_test_files(repo: pathlib.Path) -> list[pathlib.Path]:
    r = subprocess.run(
        ["git", "-C", str(repo), "ls-files"],
        text=True,
        capture_output=True,
        timeout=10,
    )
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip() or f"exit {r.returncode}"
        raise RuntimeError(f"git ls-files failed for {repo}: {detail}")
    out: list[pathlib.Path] = []
    for ln in r.stdout.splitlines():
        s = ln.strip()
        if not s:
            continue
        rel = pathlib.PurePosixPath(s)
        p = repo / s
        if is_candidate_test_file(rel):
            out.append(p)
        elif rel.suffix.lower() == ".rs" and p.is_file():
            try:
                # Why: match cfg(all(test, ...)) and standalone #[test] attrs, not just literal "#[cfg(test)]".
                txt = p.read_text(encoding="utf-8", errors="ignore")
                if any(RUST_CFG_TEST_RE.match(line) or RUST_TEST_ATTR_RE.match(line) for line in txt.splitlines()):
                    out.append(p)
            except OSError:
                continue
    return out


def _git(repo: pathlib.Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, text=True, capture_output=True, timeout=15)


def run_selftest() -> int:
    # 1. Linked worktree detection + deterministic env derivation
    with tempfile.TemporaryDirectory(prefix="wt-iso-test-") as td:
        base = pathlib.Path(td)
        main_repo = base / "main"
        wt_a = base / "wt-a"
        wt_b = base / "wt-b"
        main_repo.mkdir()
        _git(main_repo, "init", "-q")
        _git(main_repo, "config", "user.name", "Selftest")
        _git(main_repo, "config", "user.email", "selftest@example.invalid")
        (main_repo / "README.md").write_text("# demo\n", encoding="utf-8")
        _git(main_repo, "add", "README.md")
        _git(main_repo, "commit", "-qm", "init")
        _git(main_repo, "worktree", "add", "-q", "-b", "branch-a", str(wt_a))
        _git(main_repo, "worktree", "add", "-q", "-b", "branch-b", str(wt_b))

        main_is_wt, _, _ = is_linked_worktree(main_repo)
        a_is_wt, _, _ = is_linked_worktree(wt_a)
        b_is_wt, _, _ = is_linked_worktree(wt_b)
        if main_is_wt or not a_is_wt or not b_is_wt:
            print(f"SELFTEST_FAIL worktree detect: main={main_is_wt} a={a_is_wt} b={b_is_wt}", file=sys.stderr)
            return 1

        env_a1 = derive_env(wt_a, tmp_root=str(base / "tmp"))
        env_a2 = derive_env(wt_a, tmp_root=str(base / "tmp"))
        env_b = derive_env(wt_b, tmp_root=str(base / "tmp"))
        if env_a1 != env_a2:
            print(f"SELFTEST_FAIL non-deterministic env: {env_a1} != {env_a2}", file=sys.stderr)
            return 1
        if env_a1["PURE_TEST_STATE_DIR"] == env_b["PURE_TEST_STATE_DIR"] or env_a1["PURE_TEST_PORT"] == env_b["PURE_TEST_PORT"]:
            print(f"SELFTEST_FAIL colliding worktree envs: {env_a1} vs {env_b}", file=sys.stderr)
            return 1

        # 2. Scan positive: isolated test passes
        tdir = wt_a / "tests"
        tdir.mkdir()
        clean_f = tdir / "test_clean.py"
        clean_f.write_text(
            "import os, tempfile\n"
            "state = os.environ['PURE_TEST_STATE_DIR']\n"
            "port = int(os.environ['PURE_TEST_PORT'])\n",
            encoding="utf-8",
        )
        if scan_files([clean_f], wt_a):
            print("SELFTEST_FAIL clean test flagged", file=sys.stderr)
            return 1

        # 3. Scan negative: live state path & prod port caught
        bad_f = tdir / "test_bad.py"
        bad_f.write_text(
            'INBOX = "~/.local/share/chief-discord/inbox.jsonl"\n'
            'URL = "https://localhost:8445/healthz"\n',
            encoding="utf-8",
        )
        bad_hits = scan_files([bad_f], wt_a)
        rules = {h["rule"] for h in bad_hits}
        if not {"live_chief_discord_dir", "live_prod_port"}.issubset(rules):
            print(f"SELFTEST_FAIL expected live violations, got: {bad_hits}", file=sys.stderr)
            return 1

        # 4. Mutation/opt-out: `# isolation-ok` suppresses exact line; removing re-triggers
        ok_f = tdir / "test_optout.py"
        ok_f.write_text('CFG = "~/.config/pure/watchdog.json"  # isolation-ok (read-only)\n', encoding="utf-8")
        if scan_files([ok_f], wt_a):
            print("SELFTEST_FAIL isolation-ok line was flagged", file=sys.stderr)
            return 1
        ok_f.write_text('CFG = "~/.config/pure/watchdog.json"\n', encoding="utf-8")
        if not scan_files([ok_f], wt_a):
            print("SELFTEST_FAIL removing isolation-ok did not trigger", file=sys.stderr)
            return 1

        # 5. Inline Rust #[cfg(test)] scan: non-test line ignored, test line caught
        rs_f = wt_a / "lib.rs"
        rs_f.write_text(
            'const PROD_URL: &str = "http://localhost:8445/ok";\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    const BAD: &str = "~/.local/share/chief-discord/inbox.jsonl";\n'
            '}\n',
            encoding="utf-8",
        )
        rs_hits = scan_files([rs_f], wt_a)
        if len(rs_hits) != 1 or rs_hits[0]["rule"] != "live_chief_discord_dir" or rs_hits[0]["line"] != 4:
            print(f"SELFTEST_FAIL inline rust scan mismatch: {rs_hits}", file=sys.stderr)
            return 1

        # 6. Extended discovery (#[cfg(all(test, unix))]) + Path.home() / bind-all live ports
        rs_unix = wt_a / "unix_mod.rs"
        rs_unix.write_text(
            '#[cfg(all(test, unix))]\n'
            'mod tests {\n'
            '    const U: &str = "http://0.0.0.0:8445/x";\n'
            '    const P: &str = "http://127.0.0.1:36591/y";\n'
            '}\n',
            encoding="utf-8",
        )
        _git(wt_a, "add", "unix_mod.rs")
        discovered = {p.name for p in discover_test_files(wt_a)}
        if "unix_mod.rs" not in discovered:
            print(f"SELFTEST_FAIL discover missed cfg(all(test, unix)): {discovered}", file=sys.stderr)
            return 1
        ext_py = tdir / "test_ext_refs.py"
        ext_py.write_text(
            'from pathlib import Path\n'
            'D = Path.home() / ".local/share/chief-discord"\n'
            'A = "http://0.0.0.0:8445"\n'
            'B = "http://127.0.0.1:8446"\n'
            'C = "http://127.0.0.1:8428"\n',
            encoding="utf-8",
        )
        ext_hits = scan_files([rs_unix, ext_py], wt_a)
        ext_rules = {h["rule"] for h in ext_hits}
        if len(ext_hits) != 6 or ext_rules != {"live_chief_discord_dir", "live_prod_port"}:
            print(f"SELFTEST_FAIL extended live pattern mismatch: {ext_hits}", file=sys.stderr)
            return 1

    print("WORKTREE_ISOLATION_SELFTEST_OK positive=3 negative=4 mutation=1")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Worktree isolation guard & test-env allocator")
    parser.add_argument("--selftest", action="store_true", help="Run isolated temp-repo positive/negative self-tests")
    sub = parser.add_subparsers(dest="cmd")

    p_det = sub.add_parser("detect", help="Check whether --repo is a linked git worktree")
    p_det.add_argument("--repo", default=".")
    p_det.add_argument("--json", action="store_true")

    p_env = sub.add_parser("print-env", help="Emit deterministic isolated temp dirs and port")
    p_env.add_argument("--repo", default=".")
    p_env.add_argument("--format", choices=("shell", "json"), default="shell")

    p_scan = sub.add_parser("scan", help="Scan test/eval files for unguarded live state/port refs")
    p_scan.add_argument("--repo", default=".")
    p_scan.add_argument("--paths", nargs="*", help="Explicit files to scan instead of discovering test files")
    p_scan.add_argument("--json", action="store_true")

    args = parser.parse_args()
    if args.selftest:
        return run_selftest()

    if args.cmd == "detect":
        repo = pathlib.Path(args.repo).resolve()
        linked, gd, gcd = is_linked_worktree(repo)
        if args.json:
            print(json.dumps({"linked_worktree": linked, "git_dir": gd, "git_common_dir": gcd}))
        else:
            print(f"LINKED_WORKTREE={'true' if linked else 'false'} git_dir={gd} common_dir={gcd}")
        return 0

    if args.cmd == "print-env":
        env_map = derive_env(pathlib.Path(args.repo).resolve())
        if args.format == "json":
            print(json.dumps(env_map))
        else:
            for k, v in env_map.items():
                print(f"export {k}={v}")
        return 0

    if args.cmd == "scan" or args.cmd is None:
        repo = pathlib.Path(getattr(args, "repo", ".")).resolve()
        explicit = getattr(args, "paths", None)
        try:
            files = [pathlib.Path(p) for p in explicit] if explicit else discover_test_files(repo)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            print(f"WORKTREE_ISOLATION ERROR {exc}", file=sys.stderr)
            return 2
        findings = scan_files(files, repo)
        if getattr(args, "json", False):
            print(json.dumps({"ok": len(findings) == 0, "scanned": len(files), "findings": findings}))
        elif not findings:
            print(f"WORKTREE_ISOLATION PASS scanned={len(files)} findings=0")
        else:
            for f in findings:
                print(f"WORKTREE_ISOLATION FAIL {f['file']}:{f['line']} {f['rule']} | {f['fix']}")
        return 0 if not findings else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
