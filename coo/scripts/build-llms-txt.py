#!/usr/bin/env python3
"""Deterministic, zero-dep generator for llms.txt and llms-full.txt.

Builds an llmstxt.org index (llms.txt) and a single high-signal bundle
(llms-full.txt) for web LLM ingestion (e.g. Gemini Gems) without copying
files manually or dumping large Python source trees.

Usage:
  python3 coo/scripts/build-llms-txt.py [--write] [--repo PATH]
  python3 coo/scripts/build-llms-txt.py --check   [--repo PATH]
  python3 coo/scripts/build-llms-txt.py --selftest
"""

from __future__ import annotations

import argparse
import difflib
import pathlib
import sys
import tempfile
import tomllib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GITHUB_BLOB = "https://github.com/ssyuand/pure/blob/main"
GITHUB_RAW = "https://raw.githubusercontent.com/ssyuand/pure/main"

# Reading order curated for fastest architecture + invariant comprehension.
CORE_DOCS: list[tuple[str, str]] = [
    ("README.md", "Project overview, enforcement core, verified metrics, and bootstrap (English)."),
    ("README.zh-TW.md", "Project overview, enforcement core, verified metrics, and bootstrap (Traditional Chinese)."),
    ("docs/GUARD-SETUP.md", "Three-minute setup guide for out-of-git guard configs and hooks (English)."),
    ("docs/GUARD-SETUP.zh-TW.md", "Three-minute setup guide for out-of-git guard configs and hooks (Traditional Chinese)."),
    ("docs/adr/INDEX.md", "Reverse index of canonical schema-first Architectural Decision Records (pure-adr)."),
    ("docs/DECISIONS.md", "Architectural decisions, trade-offs, and rejected alternatives."),
    ("coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md", "Honest enforcement matrix distinguishing HARD-CHECKED vs POLICY-ONLY rules."),
    ("coo/gemini/plugins/syuan-core/rules/AGENTS.md", "Cross-CLI global agent standard SSOT symlinked across harnesses."),
]

# Translated docs remain listed in llms.txt but are linked as pointers in llms-full.txt
# so the single-file English bundle stays comfortably below the 200 KiB Gemini Gem budget.
TRANSLATED_DOCS: set[str] = {
    "README.zh-TW.md",
    "docs/GUARD-SETUP.zh-TW.md",
}

# Entry scripts are linked as pointers rather than inlined to keep llms-full.txt compact.
KEY_SCRIPTS: list[tuple[str, str]] = [
    ("coo/scripts/ops-eval.py", "Fast regression eval suite (built-in checks + optional out-of-git eval-targets.json)."),
    ("coo/scripts/check-test-ratchet.py", "Test-first commit ratchet blocking untested impl commits and assertion removal."),
    ("coo/scripts/check-wave-guard.py", "Smart risk-aware wave delivery & ADR guard with dependency-ordered auto-split wave recommendations."),
    ("coo/scripts/check-worktree-isolation.py", "Single-writer git worktree isolation checker."),
    ("coo/scripts/pre-push", "Local blocking pre-push hook (pure hygiene, pure-fsm verify-specs, pure-adr check, ops-eval.py, check-test-ratchet.py, check-wave-guard.py)."),
]

OPTIONAL_DOCS: list[tuple[str, str]] = [
    ("docs/ARCHITECTURE.md", "Full control-plane topology, state/security contract, and recovery matrix."),
    ("coo/gemini/plugins/syuan-core/docs/SYMPTOM-MAP.md", "Generic symptom -> check -> fix -> guard template."),
    (".github/workflows/ci.yml", "GitHub Actions CI workflow for Linux and macOS."),
]


def _normalize(text: str) -> str:
    # Why: force LF and a single trailing newline so output is byte-identical across OSes.
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"


def _blob_url(rel_path: str) -> str:
    return f"{GITHUB_BLOB}/{rel_path}"


def _raw_url(rel_path: str) -> str:
    return f"{GITHUB_RAW}/{rel_path}"


def parse_crates(repo: pathlib.Path) -> list[dict[str, object]]:
    """Parse Rust workspace crates dynamically from coo/rust/Cargo.toml."""
    ws_toml = repo / "coo/rust/Cargo.toml"
    if not ws_toml.is_file():
        return []
    ws_data = tomllib.loads(ws_toml.read_text(encoding="utf-8"))
    members = sorted(ws_data.get("workspace", {}).get("members", []))
    crates: list[dict[str, object]] = []
    for member in members:
        crate_dir = repo / "coo/rust" / member
        cargo_path = crate_dir / "Cargo.toml"
        if not cargo_path.is_file():
            continue
        data = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
        pkg = data.get("package", {})
        name = str(pkg.get("name", member))
        desc = " ".join(str(pkg.get("description", "")).split())
        bins = [str(b["name"]) for b in data.get("bin", []) if "name" in b]
        # Why: Cargo auto-discovers src/bin/*.rs without explicit [[bin]] tables.
        src_bin_dir = crate_dir / "src/bin"
        if src_bin_dir.is_dir():
            for rs_file in sorted(src_bin_dir.glob("*.rs")):
                if rs_file.stem not in bins:
                    bins.append(rs_file.stem)
        has_lib = (crate_dir / "src/lib.rs").is_file()
        has_main = (crate_dir / "src/main.rs").is_file()
        if not bins and has_main:
            bins.append(name)
        kind = "lib+bin" if (has_lib and bins) else ("lib" if has_lib else "bin")
        crates.append(
            {
                "member": member,
                "name": name,
                "kind": kind,
                "bins": sorted(bins),
                "description": desc,
                "manifest": f"coo/rust/{member}/Cargo.toml",
            }
        )
    return crates


def list_example_jsons(repo: pathlib.Path) -> list[str]:
    examples_dir = repo / "examples"
    if not examples_dir.is_dir():
        return []
    return sorted(p.relative_to(repo).as_posix() for p in examples_dir.rglob("*.json") if p.is_file())


def build_llms_txt(repo: pathlib.Path) -> str:
    crates = parse_crates(repo)
    example_jsons = list_example_jsons(repo)

    lines: list[str] = [
        "# pure",
        "",
        "> Suckless, zero-dependency multi-agent engineering harness: cross-CLI rules SSOT (`AGENTS.md`), zero-crate Rust guards and control plane, Python stdlib hooks, and tmux-native runtime.",
        "",
        f"For single-file ingestion (e.g. web LLMs or Gemini Gems), use [llms-full.txt]({_blob_url('llms-full.txt')}) ([raw]({_raw_url('llms-full.txt')})). "
        "This index follows the llmstxt.org format and is generated deterministically by `coo/scripts/build-llms-txt.py`.",
        "",
        "## Core Documentation",
        "",
    ]
    for rel_path, summary in CORE_DOCS:
        if (repo / rel_path).is_file():
            lines.append(f"- [{rel_path}]({_blob_url(rel_path)}) ([raw]({_raw_url(rel_path)})): {summary}")

    lines.extend(["", "## Examples", ""])
    for rel_path in example_jsons:
        lines.append(f"- [{rel_path}]({_blob_url(rel_path)}) ([raw]({_raw_url(rel_path)})): Example configuration template.")

    lines.extend(["", "## Key Entry Scripts", ""])
    for rel_path, summary in KEY_SCRIPTS:
        if (repo / rel_path).is_file():
            lines.append(f"- [{rel_path}]({_blob_url(rel_path)}) ([raw]({_raw_url(rel_path)})): {summary}")

    lines.extend(["", f"## Rust Crates ({len(crates)} zero-dep workspace members)", ""])
    for c in crates:
        manifest = str(c["manifest"])
        name = str(c["name"])
        kind = str(c["kind"])
        bins = list(c["bins"])  # type: ignore[arg-type]
        desc = str(c["description"])
        bin_label = f"; bin: {', '.join(bins)}" if bins else ""
        lines.append(f"- [{name}]({_blob_url(manifest)}) ({kind}{bin_label}): {desc}")

    lines.extend(["", "## Optional", ""])
    for rel_path, summary in OPTIONAL_DOCS:
        if (repo / rel_path).is_file():
            lines.append(f"- [{rel_path}]({_blob_url(rel_path)}) ([raw]({_raw_url(rel_path)})): {summary}")

    return _normalize("\n".join(lines))


def build_llms_full_txt(repo: pathlib.Path) -> str:
    crates = parse_crates(repo)
    example_jsons = list_example_jsons(repo)

    parts: list[str] = [
        "# pure — Full Context Bundle (llms-full.txt)",
        "",
        "Repository: https://github.com/ssyuand/pure",
        "Index: " + _raw_url("llms.txt"),
        "Generator: coo/scripts/build-llms-txt.py (deterministic, no timestamps)",
        "",
        "Note: Key Python/shell enforcement scripts are summarized as pointers at the end",
        "rather than inlined verbatim so this bundle stays compact for single-file LLM uploads.",
        "",
        "=== REPOSITORY OVERVIEW: coo/rust/Cargo.toml ===",
        "",
        f"Zero-dependency Rust workspace ({len(crates)} members, single Cargo.lock, edition 2024):",
        "",
        "| Crate | Kind | Binaries | Description |",
        "| --- | --- | --- | --- |",
    ]
    for c in crates:
        bins = list(c["bins"])  # type: ignore[arg-type]
        bin_str = ", ".join(f"`{b}`" for b in bins) if bins else "-"
        parts.append(f"| `{c['name']}` | `{c['kind']}` | {bin_str} | {c['description']} |")

    bundle_files = [
        rel for rel, _ in CORE_DOCS if rel not in TRANSLATED_DOCS and (repo / rel).is_file()
    ] + example_jsons
    for rel_path in bundle_files:
        content = _normalize((repo / rel_path).read_text(encoding="utf-8"))
        parts.extend(["", f"=== FILE: {rel_path} ===", "", content.rstrip("\n")])

    translated_entries = [
        (rel, summary)
        for rel, summary in CORE_DOCS
        if rel in TRANSLATED_DOCS and (repo / rel).is_file()
    ]
    if translated_entries:
        parts.extend(
            [
                "",
                "=== TRANSLATED DOCUMENTATION (pointers only, not duplicated inline) ===",
                "",
            ]
        )
        for rel_path, summary in translated_entries:
            parts.append(f"- {rel_path}: {summary}")
            parts.append(f"  blob: {_blob_url(rel_path)}")
            parts.append(f"  raw:  {_raw_url(rel_path)}")

    parts.extend(
        [
            "",
            "=== KEY ENTRY SCRIPTS (pointers only, not inlined) ===",
            "",
        ]
    )
    for rel_path, summary in KEY_SCRIPTS:
        if (repo / rel_path).is_file():
            parts.append(f"- {rel_path}: {summary}")
            parts.append(f"  blob: {_blob_url(rel_path)}")
            parts.append(f"  raw:  {_raw_url(rel_path)}")

    return _normalize("\n".join(parts))


def _check_outputs(repo: pathlib.Path, outputs: dict[str, str]) -> int:
    stale: list[str] = []
    for filename, expected in outputs.items():
        path = repo / filename
        if not path.is_file():
            print(f"MISSING: {filename} (run: python3 coo/scripts/build-llms-txt.py --write)", file=sys.stderr)
            stale.append(filename)
            continue
        actual = path.read_text(encoding="utf-8")
        if actual != expected:
            print(f"DRIFT: {filename} is out of date (run: python3 coo/scripts/build-llms-txt.py --write)", file=sys.stderr)
            diff = list(
                difflib.unified_diff(
                    actual.splitlines(keepends=True),
                    expected.splitlines(keepends=True),
                    fromfile=f"disk/{filename}",
                    tofile=f"generated/{filename}",
                )
            )
            for ln in diff[:20]:
                sys.stderr.write(ln)
            if len(diff) > 20:
                print(f"... ({len(diff) - 20} more diff lines truncated)", file=sys.stderr)
            stale.append(filename)
    if stale:
        return 1
    print(f"LLMS_TXT_OK files={len(outputs)} " + " ".join(f"{k}={len(v.encode('utf-8'))}B" for k, v in outputs.items()))
    return 0


def _write_outputs(repo: pathlib.Path, outputs: dict[str, str]) -> int:
    for filename, content in outputs.items():
        path = repo / filename
        path.write_text(content, encoding="utf-8", newline="\n")
    print(f"LLMS_TXT_WROTE files={len(outputs)} " + " ".join(f"{k}={len(v.encode('utf-8'))}B" for k, v in outputs.items()))
    return 0


def run_selftest() -> int:
    with tempfile.TemporaryDirectory(prefix="llms-txt-selftest-") as td:
        root = pathlib.Path(td)
        # Minimal Rust workspace with 1 lib crate and 1 auto-discovered src/bin crate.
        (root / "coo/rust/demo-lib/src").mkdir(parents=True)
        (root / "coo/rust/demo-sup/src/bin").mkdir(parents=True)
        (root / "coo/rust/Cargo.toml").write_text(
            '[workspace]\nmembers = ["demo-sup", "demo-lib"]\n',
            encoding="utf-8",
        )
        (root / "coo/rust/demo-lib/Cargo.toml").write_text(
            '[package]\nname = "demo-lib"\nversion = "0.1.0"\ndescription = "Shared lib"\n',
            encoding="utf-8",
        )
        (root / "coo/rust/demo-lib/src/lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        (root / "coo/rust/demo-sup/Cargo.toml").write_text(
            '[package]\nname = "demo-sup"\nversion = "0.1.0"\ndescription = "Supervisor bins"\n',
            encoding="utf-8",
        )
        (root / "coo/rust/demo-sup/src/bin/alpha.rs").write_text("fn main() {}\n", encoding="utf-8")
        (root / "coo/rust/demo-sup/src/bin/beta.rs").write_text("fn main() {}\n", encoding="utf-8")

        for rel, _ in CORE_DOCS:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"# {rel}\n\nInitial body.\n", encoding="utf-8")
        for rel, _ in KEY_SCRIPTS:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# script placeholder\n", encoding="utf-8")
        ex_b = root / "examples/b.json"
        ex_a = root / "examples/a.json"
        ex_a.parent.mkdir(parents=True, exist_ok=True)
        ex_b.write_text('{"b": 2}\n', encoding="utf-8")
        ex_a.write_text('{"a": 1}\n', encoding="utf-8")

        # 1. Missing outputs must fail --check.
        outs1 = {"llms.txt": build_llms_txt(root), "llms-full.txt": build_llms_full_txt(root)}
        assert _check_outputs(root, outs1) == 1, "missing files should fail --check"

        # 2. Write then verify --check passes and output is deterministic.
        assert _write_outputs(root, outs1) == 0
        assert _check_outputs(root, outs1) == 0, "freshly written files should pass --check"
        outs2 = {"llms.txt": build_llms_txt(root), "llms-full.txt": build_llms_full_txt(root)}
        assert outs1 == outs2, "generation must be deterministic"

        # 3. Verify dynamic crate parsing (sorted + auto-discovered src/bin), sorted examples,
        # and translated docs pointer-only handling in llms-full.txt while listed in llms.txt.
        idx_txt = outs1["llms.txt"]
        full = outs1["llms-full.txt"]
        assert "alpha" in full and "beta" in full, "src/bin auto-discovery missing"
        assert full.index("demo-lib") < full.index("demo-sup"), "crates must be sorted"
        assert full.index("examples/a.json") < full.index("examples/b.json"), "examples must be sorted"
        assert "script placeholder" not in full, "entry scripts must NOT be inlined verbatim"
        assert "docs/adr/INDEX.md" in idx_txt and "=== FILE: docs/adr/INDEX.md ===" in full, "ADR INDEX.md must be listed and inlined"
        for trans in sorted(TRANSLATED_DOCS):
            assert trans in idx_txt, f"translated doc {trans} must stay listed in llms.txt"
            assert f"=== FILE: {trans} ===" not in full, f"translated doc {trans} must NOT be inlined in llms-full.txt"
            assert f"- {trans}:" in full, f"translated doc {trans} pointer missing in llms-full.txt"
        assert "=== TRANSLATED DOCUMENTATION (pointers only, not duplicated inline) ===" in full

        # 4. Negative mutation: source doc edit must cause --check to fail.
        (root / "README.md").write_text("# README.md\n\nMutated body.\n", encoding="utf-8")
        outs_mut = {"llms.txt": build_llms_txt(root), "llms-full.txt": build_llms_full_txt(root)}
        assert _check_outputs(root, outs_mut) == 1, "stale llms-full.txt after source edit must fail --check"

        # 5. Re-write brings --check back to green.
        assert _write_outputs(root, outs_mut) == 0
        assert _check_outputs(root, outs_mut) == 0

        # 6. Negative mutation: direct tamper of llms.txt must fail --check.
        (root / "llms.txt").write_text("# tampered\n", encoding="utf-8")
        assert _check_outputs(root, outs_mut) == 1, "tampered llms.txt must fail --check"

    print("LLMS_TXT_SELFTEST_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify deterministic llms.txt and llms-full.txt.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Write llms.txt and llms-full.txt (default).")
    mode.add_argument("--check", action="store_true", help="Verify on-disk files match generated bytes.")
    mode.add_argument("--selftest", action="store_true", help="Run positive and negative drift mutation tests.")
    parser.add_argument("--repo", type=pathlib.Path, default=REPO_ROOT, help="Repository root (default: auto).")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    repo = args.repo.resolve()
    outputs = {
        "llms.txt": build_llms_txt(repo),
        "llms-full.txt": build_llms_full_txt(repo),
    }
    if args.check:
        return _check_outputs(repo, outputs)
    return _write_outputs(repo, outputs)


if __name__ == "__main__":
    sys.exit(main())
