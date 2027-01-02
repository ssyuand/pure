#!/usr/bin/env python3
"""Comprehensive TDD test suite for Smart Risk-Aware Wave Delivery Guard & pure-tasks plan-waves.

Covers:
  - coo/scripts/check-wave-guard.py:
      * Subsystem + deployment/runtime surface classification (client, server,
        infra, guards, rust-bin:<crate>, generic areas).
      * Cohesion vs cross-surface coupling: cohesive 15-file and 30-file single-
        surface features PASS cleanly (zero dumb flat file-count blocking).
      * Risk-weighted blast-radius scoring: deployment-surface mixing, critical-
        surface 2x path weighting (killswitch/firewall/auth/security/deploy/
        hooks/pre-push/pre-tool-guard/systemd/migration/update/fsm/ratchet),
        churn concentration across surfaces, and extreme multi-subsystem sprawl.
      * Exact boundaries (subsystems=2/3, cross files=7/8, risk_score=35/36,
        multi-surface churn=1499/1500, multi-subsystem sprawl=29/30).
      * Smart auto-split wave recommender (--suggest-plan + automatic on FAIL/
        JSON): deterministic dependency ordering (foundation -> server/guards ->
        client/binaries -> infra/CI) + ready-to-run pure-tasks plan-waves cmd.
      * Exclusions: docs (*.md), llms*.txt, test files (matching check-test-
        ratchet.py), lockfiles, binary/compressed assets, pure -M 0-diff renames
        (while renames with edits stay counted).
      * Auditable Wave-Scope: trailer (>= 16 non-ws chars, rejecting empty/
        short/space-padded/low-entropy/boilerplate), NEVER silently bypassing.
      * Fail-closed git error handling, merge-base handling, --selftest, and
        empirical mutation checks.
  - Rust pure-tasks plan-waves + depends_on enforcement on promote/
    claim/set/next, WIP=1 compliance (open/review), --backlog-all, atomic
    all-or-nothing collision rollback, redaction, and pure-fsm parity.
  - coo/scripts/pre-push fail-closed wiring for check-wave-guard.py.

Zero external dependencies (Python 3 stdlib only). Uses isolated tempdirs only.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WAVE_GUARD_PATH = REPO_ROOT / "coo/scripts/check-wave-guard.py"
PRE_PUSH_PATH = REPO_ROOT / "coo/scripts/pre-push"


def _find_pure_tasks_bin() -> pathlib.Path:
    env_bin = os.environ.get("PURE_TASKS_BIN", "").strip()
    if env_bin:
        p = pathlib.Path(env_bin).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        p = pathlib.Path(env_dir).expanduser() / "pure-tasks"
        if p.is_file() and os.access(p, os.X_OK):
            return p
    for cand in (
        REPO_ROOT / "coo/rust/target/release/pure-tasks",
        REPO_ROOT / "coo/rust/target/debug/pure-tasks",
        pathlib.Path.home() / ".local/bin/pure-tasks",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    which_bin = shutil.which("pure-tasks")
    if which_bin:
        p = pathlib.Path(which_bin)
        if p.is_file() and os.access(p, os.X_OK):
            return p
    raise AssertionError("missing compiled Rust pure-tasks binary (build pure-tasks or set PURE_TASKS_BIN)")


def _load_wave_guard_module():
    if not WAVE_GUARD_PATH.is_file():
        raise AssertionError(f"missing wave guard script: {WAVE_GUARD_PATH}")
    spec = importlib.util.spec_from_file_location("check_wave_guard_mod", WAVE_GUARD_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load wave guard script: {WAVE_GUARD_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        timeout=20,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
    return proc


def _init_git_repo(repo: pathlib.Path) -> str:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Wave Test")
    _git(repo, "config", "user.email", "wave-test@example.invalid")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "chore: initial commit")
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


DEFAULT_RATIONALE_FOOTER = (
    "\n\nDecision: scope change cleanly within verified wave boundary"
    "\nTrade-off & why: keeps rollback surface isolated vs bundling unrelated modules"
)


def _write_files_and_commit(
    repo: pathlib.Path,
    files: dict[str, str],
    message: str,
    *,
    include_rationale: bool = True,
) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    full_msg = message + (DEFAULT_RATIONALE_FOOTER if include_rationale else "")
    _git(repo, "commit", "-m", full_msg)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _run_wave_guard(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(WAVE_GUARD_PATH), *args],
        text=True,
        capture_output=True,
        timeout=30,
    )


def _run_tasks(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(_find_pure_tasks_bin()), *args],
        text=True,
        capture_output=True,
        timeout=30,
    )


def _find_pure_fsm_bin() -> pathlib.Path | None:
    v = os.environ.get("PURE_FSM_BIN", "").strip()
    if v:
        p = pathlib.Path(v)
        if p.is_file() and os.access(p, os.X_OK):
            return p
    env_dir = os.environ.get("PURE_BIN_DIR", "").strip()
    if env_dir:
        p = pathlib.Path(env_dir) / "pure-fsm"
        if p.is_file() and os.access(p, os.X_OK):
            return p
    for rel in ("coo/rust/target/release/pure-fsm", "coo/rust/target/debug/pure-fsm"):
        p = REPO_ROOT / rel
        if p.is_file() and os.access(p, os.X_OK):
            return p
    return None


class TestWaveGuardClassificationAndExclusions(unittest.TestCase):
    def test_subsystem_surface_and_critical_classification(self) -> None:
        mod = _load_wave_guard_module()
        cases = [
            # (path, expected_subsystem, expected_surface, expect_critical)
            ("coo/rust/pure-cli/src/main.rs", "coo/rust/pure-cli", "rust-bin:pure-cli", False),
            ("coo/rust/pure-fsm/src/task_fsm.rs", "coo/rust/pure-fsm", "rust-bin:pure-fsm", True),
            ("coo/rust/Cargo.toml", "coo/rust", "rust-workspace", False),
            ("coo/scripts/check-wave-guard.py", "coo/scripts", "guards", False),
            ("coo/scripts/pre-push", "coo/scripts", "guards", True),
            ("coo/gemini/plugins/syuan-core/scripts/pre-tool-guard.py", "coo/gemini/plugins/syuan-core", "guards", True),
            (".github/workflows/ci.yml", ".github/workflows", "guards", False),
            ("client-ref/src/App.tsx", "client-ref", "client", False),
            ("client-ref/src/auth/login.ts", "client-ref", "client", True),
            ("client-ref/package.json", "client-ref", "client", False),
            ("server/netlog/ingest.py", "server/netlog", "server", False),
            ("server/netlogd/killswitch.go", "server/netlogd", "server", True),
            ("server/ops/deploy.sh", "server/ops", "infra", True),
            ("server/scripts/firewall.nft", "server/scripts", "infra", True),
            ("coo/debian/chief-core.system.service", "coo/debian", "infra", True),
            ("openwrt/etc/firewall.user", "openwrt/etc", "infra", True),
            ("coo/bin/pure", "coo/bin", "infra", False),
            ("packages/billing/migrations/001.sql", "packages/billing", "pkg:packages/billing", True),
            ("src/util.py", "src", "area:src", False),
            ("Makefile", "root", "root", False),
            ("coo\\rust\\pure-hub\\src\\doctor.rs", "coo/rust/pure-hub", "rust-bin:pure-hub", False),
        ]
        for rel_path, exp_sub, exp_surf, exp_crit in cases:
            self.assertEqual(mod.classify_subsystem(rel_path), exp_sub, f"subsystem mismatch for {rel_path!r}")
            self.assertEqual(mod.classify_surface(rel_path), exp_surf, f"surface mismatch for {rel_path!r}")
            tags = mod.detect_critical_tags(rel_path)
            self.assertEqual(bool(tags), exp_crit, f"critical mismatch for {rel_path!r}: tags={tags}")

    def test_exclusions_docs_tests_lockfiles_assets_and_pure_renames(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-guard-excl-") as td:
            repo = pathlib.Path(td)
            _init_git_repo(repo)
            seed_files: dict[str, str] = {}
            for sub in ("client-ref/src", "server/netlog", "server/ops", "coo/rust/crate-a/src"):
                for i in range(4):
                    seed_files[f"{sub}/old_{i}.py"] = f"VALUE = {i}\n"
            base = _write_files_and_commit(repo, seed_files, "chore: seed files for pure rename test")

            # Pure 0-diff renames across 4 surfaces (16 files) + docs + tests + lockfiles + binary assets.
            for sub in ("client-ref/src", "server/netlog", "server/ops", "coo/rust/crate-a/src"):
                for i in range(4):
                    _git(repo, "mv", f"{sub}/old_{i}.py", f"{sub}/new_{i}.py")

            excluded_files = {
                "docs/GUIDE.md": "# guide\n" * 400,
                "coo/gemini/plugins/syuan-core/docs/ENFORCEMENT.md": "# matrix\n" * 200,
                "llms.txt": "index\n" * 100,
                "llms-full.txt": "bundle\n" * 3000,
                "coo/rust/Cargo.lock": "lock\n" * 3000,
                "client-ref/package-lock.json": "{}\n" * 3000,
                "coo/scripts/test_demo.py": "assert 1 + 1 == 2\n" * 500,
                "coo/rust/crate-a/tests/integration.rs": "fn t() { assert_eq!(1, 1); }\n" * 500,
                "client-ref/test/card.test.ts": "assert.ok(x);\n" * 500,
                "client-ref/__tests__/helper.ts": "export const h = 1;\n" * 500,
                "coo/scripts/ops-eval.py": "# eval\n" * 500,
                "coo/scripts/check-test-ratchet.py": "# ratchet\n" * 500,
                "coo/debian/demo_selftest.py": "# selftest\n" * 500,
                "assets/logo.png": "PNG",
                "assets/icon.svg": "<svg/>",
                "assets/favicon.ico": "ICO",
                "assets/archive.tar.gz": "GZIP",
            }
            for rel, content in excluded_files.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "chore: pure renames, docs, tests, lockfiles, assets")

            proc = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            res = json.loads(proc.stdout)
            self.assertTrue(res["ok"])
            self.assertEqual(res["prod_files"], 0)
            self.assertEqual(res["subsystem_count"], 0)
            self.assertEqual(res["surface_count"], 0)
            self.assertEqual(res["prod_churn_lines"], 0)
            self.assertGreaterEqual(len(res["excluded_files"]), 30)

    def test_rename_with_diff_is_counted_as_prod_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-guard-ren-edit-") as td:
            repo = pathlib.Path(td)
            _init_git_repo(repo)
            seed: dict[str, str] = {}
            for sub in ("server/netlog", "client-ref/src", "server/ops"):
                for i in range(3):
                    seed[f"{sub}/m{i}.py"] = "\n".join(f"V_{sub.replace('/', '_')}_{i}_{k} = {k}" for k in range(20)) + "\n"
            base = _write_files_and_commit(repo, seed, "chore: seed")

            for sub in ("server/netlog", "client-ref/src", "server/ops"):
                for i in range(3):
                    _git(repo, "mv", f"{sub}/m{i}.py", f"{sub}/m{i}_v2.py")
                    p = repo / f"{sub}/m{i}_v2.py"
                    p.write_text(p.read_text(encoding="utf-8") + "ADDED = 99\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "refactor: rename with edits across 3 surfaces")

            proc = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            res = json.loads(proc.stdout)
            self.assertFalse(res["ok"])
            self.assertEqual(res["prod_files"], 9)
            self.assertEqual(res["surface_count"], 3)

    def test_pure_rust_cfg_test_only_diff_excluded_while_mixed_counted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-guard-rs-cfg-") as td:
            repo = pathlib.Path(td)
            _init_git_repo(repo)
            rs_v1 = (
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::add;\n"
                "    #[test]\n"
                "    fn t_one() { assert_eq!(add(1, 2), 3); }\n"
                "}\n"
            )
            base = _write_files_and_commit(repo, {"coo/rust/pure-cli/src/lib.rs": rs_v1}, "chore: seed rust lib")

            # Pure #[cfg(test)]-only edit with bare test commit message -> excluded as rust_cfg_test_only!
            rs_v2 = rs_v1.replace(
                "fn t_one() { assert_eq!(add(1, 2), 3); }",
                "fn t_one() { assert_eq!(add(1, 2), 3); }\n    #[test]\n    fn t_two() { assert_eq!(add(2, 3), 5); }",
            )
            _write_files_and_commit(
                repo,
                {"coo/rust/pure-cli/src/lib.rs": rs_v2},
                "test: add inline rust unit test",
                include_rationale=False,
            )
            p_pure = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_pure.returncode, 0, p_pure.stdout + p_pure.stderr)
            j_pure = json.loads(p_pure.stdout)
            self.assertTrue(j_pure["ok"])
            self.assertEqual(j_pure["prod_files"], 0)
            self.assertTrue(any(e["reason"] == "rust_cfg_test_only" for e in j_pure["excluded_files"]))

            # Editing production code alongside #[cfg(test)] -> MUST be counted as prod file!
            base2 = _git(repo, "rev-parse", "HEAD").stdout.strip()
            rs_v3 = rs_v2.replace("a + b", "a.saturating_add(b)")
            _write_files_and_commit(
                repo,
                {"coo/rust/pure-cli/src/lib.rs": rs_v3},
                "fix: saturating add",
                include_rationale=False,
            )
            p_mix = _run_wave_guard(["--repo", str(repo), "--base", base2, "--head", "HEAD", "--json"])
            self.assertEqual(p_mix.returncode, 1)
            j_mix = json.loads(p_mix.stdout)
            self.assertEqual(j_mix["prod_files"], 1)


class TestSmartRiskAwareWaveGuard(unittest.TestCase):
    def _eval_synthetic_files(
        self,
        files: dict[str, str],
        msg: str = "feat: wave test",
        extra_args: list[str] | None = None,
        *,
        include_rationale: bool = True,
    ) -> tuple[int, dict, str]:
        with tempfile.TemporaryDirectory(prefix="wave-guard-case-") as td:
            repo = pathlib.Path(td)
            base = _init_git_repo(repo)
            _write_files_and_commit(repo, files, msg, include_rationale=include_rationale)
            extras = extra_args or []
            p_json = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json", *extras])
            p_txt = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", *extras])
            self.assertEqual(p_json.returncode, p_txt.returncode, "JSON and text CLI exit codes must match")
            return p_json.returncode, json.loads(p_json.stdout), p_txt.stdout

    def test_cohesive_single_surface_large_feature_passes_without_dumb_splitting(self) -> None:
        # 15 cohesive files inside ONE surface (client-ref/) -> MUST PASS!
        files_15 = {
            f"client-ref/src/components/Panel{i:02d}.tsx": "".join(f"export const c{k} = {k};\n" for k in range(60))
            for i in range(15)
        }
        rc15, j15, _ = self._eval_synthetic_files(files_15)
        self.assertEqual(rc15, 0)
        self.assertTrue(j15["ok"])
        self.assertTrue(j15["cohesive"])
        self.assertEqual(j15["prod_files"], 15)
        self.assertEqual(j15["surface_count"], 1)
        self.assertEqual(j15["subsystem_count"], 1)

        # Even 30 cohesive files + 2400 churn lines inside ONE Rust crate -> MUST PASS!
        files_30 = {
            f"coo/rust/pure-discord/src/mod_{i:02d}.rs": "".join(f"pub fn f{k}() -> i32 {{ {k} }}\n" for k in range(80))
            for i in range(30)
        }
        rc30, j30, _ = self._eval_synthetic_files(files_30)
        self.assertEqual(rc30, 0)
        self.assertTrue(j30["ok"])
        self.assertTrue(j30["cohesive"])
        self.assertEqual(j30["surface_count"], 1)
        self.assertEqual(j30["subsystem_count"], 1)

        # Small 2-surface normal bugfix (2 server + 2 client = 4 files, low churn) -> MUST PASS!
        small_2surf = {
            "server/netlog/handler.py": "def h(): return 1\n",
            "server/netlog/model.py": "class M: pass\n",
            "client-ref/src/App.tsx": "export const App = () => null;\n",
            "client-ref/src/api.ts": "export const fetchData = () => 1;\n",
        }
        rc_sm, j_sm, _ = self._eval_synthetic_files(small_2surf)
        self.assertEqual(rc_sm, 0)
        self.assertTrue(j_sm["ok"])
        self.assertEqual(j_sm["surface_count"], 2)

    def test_entangled_three_surface_push_fails_with_dependency_ordered_wave_plan(self) -> None:
        # Entangled client + server + infra push (3+3+3 = 9 files) -> MUST FAIL and order server -> client -> infra!
        entangled = {
            "client-ref/src/App.tsx": "export const App = () => 1;\n" * 20,
            "client-ref/src/Card.tsx": "export const Card = () => 2;\n" * 20,
            "client-ref/src/store.ts": "export const state = {};\n" * 20,
            "server/netlog/ingest.py": "def ingest(): pass\n" * 20,
            "server/netlog/query.py": "def query(): pass\n" * 20,
            "server/netlog/schema.py": "SCHEMA = 1\n" * 20,
            "server/ops/deploy.sh": "echo deploy\n" * 20,
            "server/ops/firewall.nft": "table inet filter {}\n" * 20,
            "server/ops/systemd-unit.service": "[Unit]\nDescription=demo\n" * 10,
        }
        rc, res, txt = self._eval_synthetic_files(entangled)
        self.assertEqual(rc, 1)
        self.assertFalse(res["ok"])
        self.assertEqual(res["surface_count"], 3)
        self.assertEqual(res["subsystem_count"], 3)
        self.assertTrue(any(v.startswith("cross_subsystem_entanglement:") for v in res["violations"]))
        self.assertTrue(any(v.startswith("high_risk_multi_surface:") for v in res["violations"]))

        # Verify dependency-ordered recommended_waves: server BEFORE client BEFORE infra!
        waves = res["recommended_waves"]
        self.assertEqual(len(waves), 3, f"expected 3 ordered waves, got {waves}")
        surfaces_in_order = [w["surface"] for w in waves]
        self.assertEqual(surfaces_in_order, ["server", "client", "infra"])
        self.assertEqual(waves[0]["depends_on"], [])
        self.assertEqual(waves[1]["depends_on"], [waves[0]["wave"]])
        self.assertEqual(waves[2]["depends_on"], [waves[1]["wave"]])
        self.assertIn("pure-tasks plan-waves", res["suggested_plan_cmd"])
        self.assertNotIn("pure-tasks.py", res["suggested_plan_cmd"])
        self.assertIn("pure-tasks plan-waves", txt)
        self.assertNotIn("pure-tasks.py", txt)
        self.assertIn("server", txt)
        self.assertIn("client", txt)
        self.assertIn("infra", txt)

    def test_critical_surface_2x_weighting_catches_high_risk_two_surface_push(self) -> None:
        # 2 surfaces (server + infra), 6 files: 4 critical (auth, killswitch, firewall, deploy) -> risk_score >= 36 -> FAIL!
        crit_files = {
            "server/netlog/auth.py": "def verify(): pass\n" * 10,
            "server/netlog/killswitch.py": "def trip(): pass\n" * 10,
            "server/netlog/helper.py": "def h(): pass\n" * 10,
            "server/ops/firewall.nft": "table inet f {}\n" * 10,
            "server/ops/deploy.sh": "echo deploy\n" * 10,
            "server/ops/env.sh": "echo env\n" * 10,
        }
        rc_crit, j_crit, _ = self._eval_synthetic_files(crit_files)
        self.assertEqual(rc_crit, 1)
        self.assertFalse(j_crit["ok"])
        self.assertEqual(j_crit["critical_file_count"], 4)
        self.assertGreaterEqual(j_crit["risk_score"], 36)
        self.assertTrue(any(v.startswith("high_risk_multi_surface:") for v in j_crit["violations"]))
        # Wave order must put server before infra!
        self.assertEqual([w["surface"] for w in j_crit["recommended_waves"]], ["server", "infra"])

        # Same 6 files in the SAME 2 surfaces WITHOUT critical paths -> risk_score = 6 + 10 + 4 = 20 -> PASS!
        benign_files = {
            "server/netlog/fmt_a.py": "def a(): pass\n" * 10,
            "server/netlog/fmt_b.py": "def b(): pass\n" * 10,
            "server/netlog/fmt_c.py": "def c(): pass\n" * 10,
            "server/ops/note_a.sh": "echo a\n" * 10,
            "server/ops/note_b.sh": "echo b\n" * 10,
            "server/ops/note_c.sh": "echo c\n" * 10,
        }
        rc_ok, j_ok, _ = self._eval_synthetic_files(benign_files)
        self.assertEqual(rc_ok, 0)
        self.assertTrue(j_ok["ok"])
        self.assertEqual(j_ok["critical_file_count"], 0)
        self.assertLess(j_ok["risk_score"], 36)

    def test_exact_boundaries_subsystems_churn_and_sprawl(self) -> None:
        # Boundary 1: 3 subsystems, 7 normal files (low churn) -> risk=7+20+8=35 < 36 & files=7 < 8 -> PASS
        files_3x7 = {
            "coo/rust/a/src/f1.rs": "pub fn f() {}\n",
            "coo/rust/a/src/f2.rs": "pub fn f() {}\n",
            "coo/rust/a/src/f3.rs": "pub fn f() {}\n",
            "coo/rust/b/src/f1.rs": "pub fn f() {}\n",
            "coo/rust/b/src/f2.rs": "pub fn f() {}\n",
            "coo/rust/c/src/f1.rs": "pub fn f() {}\n",
            "coo/rust/c/src/f2.rs": "pub fn f() {}\n",
        }
        rc_7, j_7, _ = self._eval_synthetic_files(files_3x7)
        self.assertEqual(rc_7, 0)
        self.assertTrue(j_7["ok"])
        self.assertEqual(j_7["prod_files"], 7)

        # Boundary 1b: 3 subsystems, 8 normal files -> FAIL
        files_3x8 = dict(files_3x7)
        files_3x8["coo/rust/c/src/f3.rs"] = "pub fn f() {}\n"
        rc_8, j_8, _ = self._eval_synthetic_files(files_3x8)
        self.assertEqual(rc_8, 1)
        self.assertFalse(j_8["ok"])
        self.assertTrue(any(v.startswith("cross_subsystem_entanglement:") for v in j_8["violations"]))

        # Boundary 2: multi-surface churn 1499 PASS vs 1500 FAIL
        files_1499 = {
            "server/netlog/a.py": "".join(f"a_{i} = {i}\n" for i in range(750)),
            "client-ref/src/b.ts": "".join(f"export const b_{i} = {i};\n" for i in range(749)),
        }
        rc_1499, j_1499, _ = self._eval_synthetic_files(files_1499)
        self.assertEqual(rc_1499, 0)
        self.assertTrue(j_1499["ok"])
        self.assertEqual(j_1499["prod_churn_lines"], 1499)

        files_1500 = {
            "server/netlog/a.py": "".join(f"a_{i} = {i}\n" for i in range(750)),
            "client-ref/src/b.ts": "".join(f"export const b_{i} = {i};\n" for i in range(750)),
        }
        rc_1500, j_1500, _ = self._eval_synthetic_files(files_1500)
        self.assertEqual(rc_1500, 1)
        self.assertFalse(j_1500["ok"])
        self.assertEqual(j_1500["prod_churn_lines"], 1500)
        self.assertTrue(any(v.startswith("high_churn_multi_surface:") for v in j_1500["violations"]))

        # Boundary 3: multi-subsystem sprawl within same surface ('guards'): 29 PASS vs 30 FAIL
        files_29 = {f"coo/scripts/m_{i:02d}.py": "x = 1\n" for i in range(28)}
        files_29[".github/workflows/extra.yml"] = "name: extra\n"
        rc_29, j_29, _ = self._eval_synthetic_files(files_29)
        self.assertEqual(rc_29, 0)
        self.assertTrue(j_29["ok"])
        self.assertEqual(j_29["prod_files"], 29)

        files_30 = dict(files_29)
        files_30["coo/scripts/m_28.py"] = "x = 1\n"
        rc_30, j_30, _ = self._eval_synthetic_files(files_30)
        self.assertEqual(rc_30, 1)
        self.assertFalse(j_30["ok"])
        self.assertTrue(any(v.startswith("extreme_multi_subsystem_sprawl:") for v in j_30["violations"]))
        self.assertGreaterEqual(len(j_30["recommended_waves"]), 2)

    def test_suggest_plan_flag_works_on_passing_multi_surface_change(self) -> None:
        files = {
            "coo/rust/pure-common/src/types.rs": "pub struct Wire;\n",
            "coo/rust/pure-discord/src/send.rs": "pub fn send() {}\n",
        }
        rc, res, txt = self._eval_synthetic_files(files, extra_args=["--suggest-plan"])
        self.assertEqual(rc, 0)
        self.assertTrue(res["ok"])
        self.assertEqual([w["surface"] for w in res["recommended_waves"]], ["rust-bin:pure-common", "rust-bin:pure-discord"])
        self.assertIn("pure-tasks plan-waves", txt)
        self.assertNotIn("pure-tasks.py", txt)
        self.assertIn("rust-bin:pure-common", txt)

    def test_wave_scope_trailer_validation_and_auditable_override(self) -> None:
        entangled = {
            **{f"server/netlog/f{i}.py": "x = 1\n" for i in range(3)},
            **{f"client-ref/src/f{i}.ts": "export const x = 1;\n" for i in range(3)},
            **{f"server/ops/f{i}.sh": "echo 1\n" for i in range(3)},
        }

        # Valid EN trailer overrides cleanly AND surfaces auditable override in JSON + text.
        valid_en = (
            "release: synchronized protocol 0.9.21\n\n"
            "Wave-Scope: Synchronized wire protocol 0.9.21 release coupling server and client"
        )
        rc_en, j_en, txt_en = self._eval_synthetic_files(entangled, valid_en, include_rationale=False)
        self.assertEqual(rc_en, 0)
        self.assertTrue(j_en["ok"])
        self.assertTrue(j_en["overridden"])
        self.assertEqual(len(j_en["wave_scope_overrides"]), 1)
        self.assertIn("Synchronized wire protocol 0.9.21", j_en["wave_scope_overrides"][0]["reason"])
        self.assertGreaterEqual(len(j_en["triggered_violations"]), 1)
        self.assertIn("OVERRIDE", txt_en)
        self.assertIn("Synchronized wire protocol 0.9.21", txt_en)

        # Valid Traditional Chinese trailer (>= 16 non-whitespace chars).
        valid_zh = (
            "release: protocol lockstep\n\n"
            "Wave-Scope: 跨模組通訊協定同步升級拆分會造成中間版本不相容"
        )
        rc_zh, j_zh, _ = self._eval_synthetic_files(entangled, valid_zh, include_rationale=False)
        self.assertEqual(rc_zh, 0)
        self.assertTrue(j_zh["ok"])
        self.assertTrue(j_zh["overridden"])

        # Invalid trailers MUST fail closed and surface in rejected_wave_scope_trailers.
        bad_reasons = [
            "",
            "   ",
            "short reason",
            "a b c d e f g h i j k",
            "aaaaaaaaaaaaaaaaaaaa",
            "skip skip skip skip skip",
            "foo bar foo bar foo bar",
            "bypass wave guard now",
            "just bypass wave guard for this release",
            "TODO fill reason later",
            "placeholder reason here",
            "12345678901234567890",
            "<specific architectural reason, >= 16 non-whitespace chars>",
            "Coupled release for <ticket-id> across surfaces",
        ]
        for bad in bad_reasons:
            msg = f"feat: entangled mega push\n\nWave-Scope: {bad}"
            rc_bad, j_bad, _ = self._eval_synthetic_files(entangled, msg, include_rationale=False)
            self.assertEqual(rc_bad, 1, f"invalid Wave-Scope {bad!r} should be rejected: {j_bad}")
            self.assertFalse(j_bad["ok"])
            self.assertFalse(j_bad["overridden"])
            self.assertEqual(j_bad["wave_scope_overrides"], [])
            self.assertGreaterEqual(len(j_bad["rejected_wave_scope_trailers"]), 1)

        # Mid-body prose, subject-line, and mixed-prose Wave-Scope lines must NEVER override FAIL!
        non_trailer_msgs = [
            "Wave-Scope: Atomic synchronized protocol release spoofed on subject line",
            "feat: mid body\n\nWave-Scope: Atomic synchronized protocol release inside mid-body prose\n\nTrailing prose paragraph.",
            "feat: mixed final para\n\nSome prose line.\nWave-Scope: Atomic synchronized protocol release mixed with prose",
            "feat: no blank line\nWave-Scope: Atomic synchronized protocol release without blank line separator",
        ]
        for ntm in non_trailer_msgs:
            rc_nt, j_nt, _ = self._eval_synthetic_files(entangled, ntm, include_rationale=False)
            self.assertEqual(rc_nt, 1, f"non-trailer Wave-Scope {ntm!r} must NOT override: {j_nt}")
            self.assertFalse(j_nt["overridden"])
            self.assertEqual(j_nt["wave_scope_overrides"], [])

    def test_recommended_waves_caps_long_prefix_and_sanitizes_double_colons(self) -> None:
        import shlex

        mod = _load_wave_guard_module()
        entries = [
            mod.make_file_entry("server/api/handler.py", 40),
            mod.make_file_entry("packages/foo::bar/src/mod.py", 50),
        ]
        long_repo = "very-long-repository-name-" + ("x" * 90)
        waves, cmd = mod.build_recommended_waves(entries, repo_name=long_repo)
        self.assertEqual(len(waves), 2)
        for w in waves:
            self.assertNotIn("::", str(w["title"]))
            self.assertNotIn("::", str(w["why"]))
        tokens = shlex.split(cmd)
        pfx_idx = tokens.index("--prefix") + 1
        prefix = tokens[pfx_idx]
        self.assertLessEqual(len(f"{prefix}-wave-a"), 80)

        # Feed generated --prefix and --wave args directly into Rust pure-tasks plan-waves!
        wave_args: list[str] = []
        for idx, tok in enumerate(tokens):
            if tok == "--wave":
                wave_args.extend(["--wave", tokens[idx + 1]])
        with tempfile.TemporaryDirectory(prefix="wave-plan-cmd-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            p = _run_tasks([
                "plan-waves",
                "--ledger", str(ledger),
                "--prefix", prefix,
                "--repo", "demo",
                *wave_args,
            ])
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_git_errors_fail_closed_and_diverged_merge_base(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-guard-git-") as td:
            repo = pathlib.Path(td)
            _init_git_repo(repo)
            p_bad = _run_wave_guard(["--repo", str(repo), "--base", "deadbeef0000", "--head", "HEAD", "--json"])
            self.assertEqual(p_bad.returncode, 1)
            self.assertFalse(json.loads(p_bad.stdout)["ok"])

            # Diverged branch: main adds 30 files across 3 surfaces, feature adds 2 cohesive files -> PASS via merge-base.
            _git(repo, "checkout", "-b", "feature")
            _write_files_and_commit(
                repo,
                {"client-ref/src/f1.ts": "export const a = 1;\n", "client-ref/src/f2.ts": "export const b = 2;\n"},
                "feat: focused client wave",
            )
            _git(repo, "checkout", "main")
            _write_files_and_commit(
                repo,
                {
                    **{f"server/netlog/m_{i}.py": "y = 1\n" for i in range(10)},
                    **{f"server/ops/o_{i}.sh": "echo 1\n" for i in range(10)},
                    **{f"coo/rust/x/src/r_{i}.rs": "pub fn r() {}\n" for i in range(10)},
                },
                "chore: unrelated upstream main commits",
            )
            main_sha = _git(repo, "rev-parse", "main").stdout.strip()
            feat_sha = _git(repo, "rev-parse", "feature").stdout.strip()
            p_div = _run_wave_guard(["--repo", str(repo), "--base", main_sha, "--head", feat_sha, "--json"])
            self.assertEqual(p_div.returncode, 0, p_div.stdout + p_div.stderr)
            j_div = json.loads(p_div.stdout)
            self.assertTrue(j_div["ok"])
            self.assertEqual(j_div["prod_files"], 2)
            self.assertEqual(j_div["surfaces"], {"client": 2})

    def test_builtin_selftest_and_empirical_mutations(self) -> None:
        proc = _run_wave_guard(["--selftest"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("WAVE_GUARD_SELFTEST_OK", proc.stdout)

        mod = _load_wave_guard_module()
        ok_rat = [{"commit": "unit", "decision": "keep focused", "tradeoff_why": "avoid coupling"}]
        # Mutation 1: disabling critical-surface 2x weight flips critical 2-surface 6-file push FAIL -> PASS!
        crit_entries = [
            mod.make_file_entry("server/netlog/auth.py", 20),
            mod.make_file_entry("server/netlog/killswitch.py", 20),
            mod.make_file_entry("server/netlog/helper.py", 20),
            mod.make_file_entry("server/ops/firewall.nft", 20),
            mod.make_file_entry("server/ops/deploy.sh", 20),
            mod.make_file_entry("server/ops/env.sh", 20),
        ]
        res_base = mod.evaluate_blast_radius(crit_entries, [], [], rationale_commits=ok_rat)
        self.assertFalse(res_base["ok"])
        res_mut_crit = mod.evaluate_blast_radius(crit_entries, [], [], critical_weight=1, critical_cross_bonus=0, rationale_commits=ok_rat)
        self.assertTrue(res_mut_crit["ok"], "disabling critical weighting must flip FAIL -> PASS")

        # Mutation 2: raising multi-surface churn threshold flips 1500-line 2-surface push FAIL -> PASS!
        churn_entries = [
            mod.make_file_entry("server/netlog/a.py", 750),
            mod.make_file_entry("client-ref/src/b.ts", 750),
        ]
        res_churn = mod.evaluate_blast_radius(churn_entries, [], [], rationale_commits=ok_rat)
        self.assertFalse(res_churn["ok"])
        res_mut_churn = mod.evaluate_blast_radius(churn_entries, [], [], max_multi_surface_churn=99999, rationale_commits=ok_rat)
        self.assertTrue(res_mut_churn["ok"], "raising churn threshold must flip FAIL -> PASS")

        # Mutation 3: raising cross-subsystem file threshold & risk threshold flips 3-subsystem 8-file FAIL -> PASS!
        cross_entries = [
            mod.make_file_entry("coo/rust/a/src/f1.rs", 10),
            mod.make_file_entry("coo/rust/a/src/f2.rs", 10),
            mod.make_file_entry("coo/rust/a/src/f3.rs", 10),
            mod.make_file_entry("coo/rust/b/src/f1.rs", 10),
            mod.make_file_entry("coo/rust/b/src/f2.rs", 10),
            mod.make_file_entry("coo/rust/c/src/f1.rs", 10),
            mod.make_file_entry("coo/rust/c/src/f2.rs", 10),
            mod.make_file_entry("coo/rust/c/src/f3.rs", 10),
        ]
        res_cross = mod.evaluate_blast_radius(cross_entries, [], [], rationale_commits=ok_rat)
        self.assertFalse(res_cross["ok"])
        res_mut_cross = mod.evaluate_blast_radius(cross_entries, [], [], max_cross_files=99, max_risk_score=999, rationale_commits=ok_rat)
        self.assertTrue(res_mut_cross["ok"], "raising cross thresholds must flip FAIL -> PASS")

        # Mutation 4: lowering Wave-Scope min_non_ws flips short reason reject -> accept!
        ok_strict, _ = mod.validate_wave_scope_reason("short reason")
        self.assertFalse(ok_strict)
        ok_mut, _ = mod.validate_wave_scope_reason("short reason", min_non_ws=4)
        self.assertTrue(ok_mut, "lowering min_non_ws must flip reject -> accept")


class TestPureTasksPlanWavesAndDepsEnforcement(unittest.TestCase):
    def _list_by_id(self, ledger: pathlib.Path) -> dict[str, dict]:
        proc = _run_tasks(["list", "--ledger", str(ledger), "--all", "--json"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {it["id"]: it for it in json.loads(proc.stdout)}

    def _assert_fsm_verify_ok(self, ledger: pathlib.Path) -> None:
        bin_p = _find_pure_fsm_bin()
        if bin_p is None:
            return
        proc = subprocess.run(
            [str(bin_p), "task-verify", str(ledger)],
            text=True,
            capture_output=True,
            timeout=20,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["ok"], f"pure-fsm task-verify failed: {rep}")

    def test_plan_waves_ordered_chain_and_fsm_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="plan-waves-ok-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            proc = _run_tasks([
                "plan-waves",
                "--ledger", str(ledger),
                "--prefix", "guard-rollout",
                "--repo", "pure",
                "--src-msg", "discord:9001,9002",
                "--priority", "p1",
                "--wave", "Wave A Server::Land server foundation first",
                "--wave", "Wave B Client::Ship client UI updates",
                "--wave", "Wave C Ops::Roll out infra and CI wiring",
                "--now", "1800000000",
                "--json",
            ])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["prefix"], "guard-rollout")
            self.assertEqual(len(out["waves"]), 3)
            self.assertEqual(
                [w["id"] for w in out["waves"]],
                ["guard-rollout-wave-a", "guard-rollout-wave-b", "guard-rollout-wave-c"],
            )

            items = self._list_by_id(ledger)
            self.assertEqual(items["guard-rollout-wave-a"]["status"], "open")
            self.assertEqual(items["guard-rollout-wave-a"]["depends_on"], [])
            self.assertEqual(items["guard-rollout-wave-a"]["priority"], "p1")
            self.assertEqual(items["guard-rollout-wave-a"]["src_msgs"], ["9001", "9002"])
            self.assertEqual(items["guard-rollout-wave-a"]["why"], "Land server foundation first")

            self.assertEqual(items["guard-rollout-wave-b"]["status"], "backlog")
            self.assertEqual(items["guard-rollout-wave-b"]["depends_on"], ["guard-rollout-wave-a"])

            self.assertEqual(items["guard-rollout-wave-c"]["status"], "backlog")
            self.assertEqual(items["guard-rollout-wave-c"]["depends_on"], ["guard-rollout-wave-b"])

            chk = _run_tasks(["check", "--ledger", str(ledger), "--now", "1800000010", "--json"])
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            self._assert_fsm_verify_ok(ledger)

    def test_plan_waves_respects_wip1_open_review_and_backlog_all(self) -> None:
        with tempfile.TemporaryDirectory(prefix="plan-waves-wip-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            self.assertEqual(
                _run_tasks(["add", "--ledger", str(ledger), "--id", "active-1", "--title", "Busy", "--repo", "Pure", "--status", "open"]).returncode,
                0,
            )
            p_wip = _run_tasks([
                "plan-waves",
                "--ledger", str(ledger),
                "--prefix", "queued",
                "--repo", "pure",
                "--src-msg", "1001",
                "--wave", "W1::First",
                "--wave", "W2::Second",
                "--json",
            ])
            self.assertEqual(p_wip.returncode, 0, p_wip.stdout + p_wip.stderr)
            items = self._list_by_id(ledger)
            self.assertEqual(items["queued-wave-a"]["status"], "backlog")
            self.assertEqual(items["queued-wave-b"]["status"], "backlog")
            self.assertEqual(items["queued-wave-b"]["depends_on"], ["queued-wave-a"])

            self.assertEqual(
                _run_tasks(["submit-review", "--ledger", str(ledger), "--id", "active-1"]).returncode,
                0,
            )
            p_rev = _run_tasks([
                "plan-waves",
                "--ledger", str(ledger),
                "--prefix", "queued-rev",
                "--repo", "pure",
                "--src-msg", "1002",
                "--wave", "W1::First",
                "--wave", "W2::Second",
            ])
            self.assertEqual(p_rev.returncode, 0, p_rev.stdout + p_rev.stderr)
            self.assertEqual(self._list_by_id(ledger)["queued-rev-wave-a"]["status"], "backlog")

            p_all = _run_tasks([
                "plan-waves",
                "--ledger", str(ledger),
                "--prefix", "other-plan",
                "--repo", "other",
                "--src-msg", "1003",
                "--backlog-all",
                "--wave", "W1::First",
                "--wave", "W2::Second",
            ])
            self.assertEqual(p_all.returncode, 0, p_all.stdout + p_all.stderr)
            self.assertEqual(self._list_by_id(ledger)["other-plan-wave-a"]["status"], "backlog")

            chk = _run_tasks(["check", "--ledger", str(ledger), "--json"])
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            self._assert_fsm_verify_ok(ledger)

    def test_plan_waves_validation_failures_and_atomic_collision_rollback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="plan-waves-neg-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"

            r_one = _run_tasks([
                "plan-waves", "--ledger", str(ledger), "--prefix", "p1", "--repo", "r",
                "--wave", "Only One::Not enough waves",
            ])
            self.assertEqual(r_one.returncode, 2)
            self.assertFalse(ledger.exists())

            for bad_wave in ("no separator here", "::missing title", "missing why::", "   ::   "):
                r_bad = _run_tasks([
                    "plan-waves", "--ledger", str(ledger), "--prefix", "p1", "--repo", "r",
                    "--wave", "Good::Valid reason",
                    "--wave", bad_wave,
                ])
                self.assertEqual(r_bad.returncode, 2, f"malformed wave {bad_wave!r} must fail rc=2")
                self.assertFalse(ledger.exists())

            r_long = _run_tasks([
                "plan-waves", "--ledger", str(ledger), "--prefix", "a" * 74, "--repo", "r",
                "--wave", "W1::First", "--wave", "W2::Second",
            ])
            self.assertEqual(r_long.returncode, 2)
            self.assertFalse(ledger.exists())

            r_src = _run_tasks([
                "plan-waves", "--ledger", str(ledger), "--prefix", "p1", "--repo", "r",
                "--src-msg", "discord:",
                "--wave", "W1::First", "--wave", "W2::Second",
            ])
            self.assertEqual(r_src.returncode, 2)
            self.assertFalse(ledger.exists())

            # Atomic collision rollback: col-wave-b exists -> col-wave-a MUST NOT be written.
            self.assertEqual(
                _run_tasks(["add", "--ledger", str(ledger), "--id", "col-wave-b", "--title", "Pre-existing B", "--status", "backlog"]).returncode,
                0,
            )
            before_bytes = ledger.read_bytes()
            r_col = _run_tasks([
                "plan-waves", "--ledger", str(ledger), "--prefix", "col", "--repo", "r",
                "--wave", "W1::First", "--wave", "W2::Second", "--wave", "W3::Third",
            ])
            self.assertNotEqual(r_col.returncode, 0)
            self.assertEqual(ledger.read_bytes(), before_bytes, "collision must not write partial wave chain")
            self.assertNotIn("col-wave-a", self._list_by_id(ledger))

            # Redaction of secrets & private IPs in wave title/why
            fake_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
            fake_ip = ".".join(["10", "20", "30", "40"])
            r_red = _run_tasks([
                "plan-waves", "--ledger", str(ledger), "--prefix", "red", "--repo", "r",
                "--wave", f"Clean {fake_tok}::Fix {fake_ip}",
                "--wave", "Second::Follow up",
            ])
            self.assertEqual(r_red.returncode, 0, r_red.stderr)
            raw = ledger.read_text(encoding="utf-8")
            self.assertNotIn(fake_tok, raw)
            self.assertNotIn(fake_ip, raw)

    def test_wave_dependency_enforcement_blocks_wave_b_until_wave_a_done_with_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="plan-waves-dep-") as td:
            ledger = pathlib.Path(td) / "tasks.jsonl"
            t0 = 1_800_000_000
            self.assertEqual(
                _run_tasks([
                    "plan-waves",
                    "--ledger", str(ledger),
                    "--prefix", "chain",
                    "--repo", "pure",
                    "--src-msg", "4242",
                    "--wave", "Wave A::Foundations",
                    "--wave", "Wave B::Enforcement",
                    "--wave", "Wave C::Docs",
                    "--now", str(t0),
                ]).returncode,
                0,
            )

            self.assertEqual(_run_tasks(["promote", "--ledger", str(ledger), "--id", "chain-wave-b", "--now", str(t0 + 1)]).returncode, 2)
            self.assertEqual(_run_tasks(["claim", "--ledger", str(ledger), "--id", "chain-wave-b", "--owner", "w1", "--now", str(t0 + 1)]).returncode, 2)
            self.assertEqual(_run_tasks(["set", "--ledger", str(ledger), "--id", "chain-wave-b", "--status", "open", "--now", str(t0 + 1)]).returncode, 2)
            # Direct completion (backlog -> done) MUST also be blocked while Wave A is unfinished!
            self.assertEqual(_run_tasks(["complete", "--ledger", str(ledger), "--id", "chain-wave-b", "--evidence", "sha:cheat", "--now", str(t0 + 1)]).returncode, 2)
            self.assertEqual(_run_tasks(["set", "--ledger", str(ledger), "--id", "chain-wave-b", "--status", "done", "--evidence", "sha:cheat", "--now", str(t0 + 1)]).returncode, 2)

            # block-owner and drop remain allowed on dep-blocked tasks (on a separate dep-blocked task).
            self.assertEqual(
                _run_tasks(["add", "--ledger", str(ledger), "--id", "chain-opt", "--title", "Optional", "--repo", "pure", "--status", "backlog", "--depends-on", "chain-wave-a", "--now", str(t0 + 1)]).returncode,
                0,
            )
            self.assertEqual(_run_tasks(["block-owner", "--ledger", str(ledger), "--id", "chain-opt", "--reason", "waiting", "--now", str(t0 + 1)]).returncode, 0)
            self.assertEqual(_run_tasks(["drop", "--ledger", str(ledger), "--id", "chain-opt", "--evidence", "superseded:chain-wave-b", "--now", str(t0 + 1)]).returncode, 0)

            # Even after moving Wave A to backlog (clearing WIP=1), Wave B MUST stay blocked by depends_on!
            self.assertEqual(_run_tasks(["set", "--ledger", str(ledger), "--id", "chain-wave-a", "--status", "backlog", "--now", str(t0 + 2)]).returncode, 0)
            p_dep_blk = _run_tasks(["promote", "--ledger", str(ledger), "--id", "chain-wave-b", "--now", str(t0 + 3)])
            self.assertEqual(p_dep_blk.returncode, 2, p_dep_blk.stdout + p_dep_blk.stderr)
            self.assertIn("chain-wave-a", p_dep_blk.stderr)
            self.assertEqual(_run_tasks(["claim", "--ledger", str(ledger), "--id", "chain-wave-b", "--owner", "w1", "--now", str(t0 + 3)]).returncode, 2)
            self.assertEqual(_run_tasks(["set", "--ledger", str(ledger), "--id", "chain-wave-b", "--status", "open", "--now", str(t0 + 3)]).returncode, 2)

            dec_before = json.loads(_run_tasks(["next", "--ledger", str(ledger), "--repo", "pure", "--now", str(t0 + 4), "--json"]).stdout)
            self.assertEqual(dec_before["next_ready"], "chain-wave-a")
            self.assertEqual(dec_before["derived"]["chain-wave-b"], "blocked_dep")
            self.assertEqual(dec_before["derived"]["chain-wave-c"], "blocked_dep")

            self.assertEqual(_run_tasks(["complete", "--ledger", str(ledger), "--id", "chain-wave-a", "--now", str(t0 + 5)]).returncode, 2)

            self.assertEqual(
                _run_tasks(["complete", "--ledger", str(ledger), "--id", "chain-wave-a", "--evidence", "sha:wave1ok", "--now", str(t0 + 6)]).returncode,
                0,
            )
            dec_after_a = json.loads(_run_tasks(["next", "--ledger", str(ledger), "--repo", "pure", "--now", str(t0 + 7), "--json"]).stdout)
            self.assertEqual(dec_after_a["next_ready"], "chain-wave-b")
            self.assertEqual(dec_after_a["derived"]["chain-wave-b"], "ready")
            self.assertEqual(dec_after_a["derived"]["chain-wave-c"], "blocked_dep")

            self.assertEqual(_run_tasks(["promote", "--ledger", str(ledger), "--id", "chain-wave-c", "--now", str(t0 + 8)]).returncode, 2)

            p_promo_b = _run_tasks(["promote", "--ledger", str(ledger), "--id", "chain-wave-b", "--now", str(t0 + 9)])
            self.assertEqual(p_promo_b.returncode, 0, p_promo_b.stderr)
            self.assertEqual(self._list_by_id(ledger)["chain-wave-b"]["status"], "open")

            self.assertEqual(
                _run_tasks(["complete", "--ledger", str(ledger), "--id", "chain-wave-b", "--evidence", "sha:wave2ok", "--now", str(t0 + 10)]).returncode,
                0,
            )
            self.assertEqual(_run_tasks(["promote", "--ledger", str(ledger), "--id", "chain-wave-c", "--now", str(t0 + 11)]).returncode, 0)
            self.assertEqual(
                _run_tasks(["complete", "--ledger", str(ledger), "--id", "chain-wave-c", "--evidence", "sha:wave3ok", "--now", str(t0 + 12)]).returncode,
                0,
            )

            chk = _run_tasks(["check", "--ledger", str(ledger), "--now", str(t0 + 13), "--json"])
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            self._assert_fsm_verify_ok(ledger)

            # Verify physical JSONL line count exceeds deduplicated task count (append-only events).
            physical_lines = len(ledger.read_text(encoding="utf-8").splitlines())
            self.assertGreater(physical_lines, len(self._list_by_id(ledger)))
            fsm_bin = _find_pure_fsm_bin()
            if fsm_bin is not None:
                p_fv = subprocess.run(
                    [str(fsm_bin), "task-verify", str(ledger)],
                    text=True,
                    capture_output=True,
                    timeout=20,
                )
                self.assertEqual(p_fv.returncode, 0, p_fv.stdout + p_fv.stderr)
                self.assertEqual(json.loads(p_fv.stdout)["total_lines"], physical_lines)


class TestSmartAdrEnforcement(unittest.TestCase):
    def _init_adr_repo(self, repo: pathlib.Path, *, adr_path: str = "docs/DECISIONS.md") -> str:
        _init_git_repo(repo)
        return _write_files_and_commit(
            repo,
            {
                adr_path: "# Decisions\n\nInitial record.\n",
                "server/netlog/ingest.py": "def ingest(x):\n    return x + 1\n",
                "server/netlog/auth.py": "def verify(tok):\n    return bool(tok)\n",
                "client-ref/src/App.tsx": "export const App = () => null;\n",
            },
            "chore: seed repo with ADR and baseline modules",
        )

    def test_routine_bugfix_helper_and_docs_or_tests_pass_without_adr_nag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-adr-routine-") as td:
            repo = pathlib.Path(td)
            base = self._init_adr_repo(repo)

            # 1. Small routine 1-file bugfix in existing module -> PASS, adr_required=False
            _write_files_and_commit(repo, {"server/netlog/ingest.py": "def ingest(x):\n    return x + 2\n"}, "fix: off by one")
            p1 = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
            j1 = json.loads(p1.stdout)
            self.assertTrue(j1["ok"])
            self.assertTrue(j1["repo_has_adr"])
            self.assertFalse(j1["adr_required"])

            # 2. Small new helper file in an EXISTING non-guard subsystem -> PASS, adr_required=False
            base2 = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _write_files_and_commit(repo, {"server/netlog/format_helper.py": "def fmt(v):\n    return str(v)\n"}, "refactor: extract helper")
            p2 = _run_wave_guard(["--repo", str(repo), "--base", base2, "--head", "HEAD", "--json"])
            self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
            j2 = json.loads(p2.stdout)
            self.assertTrue(j2["ok"])
            self.assertFalse(j2["adr_required"])

            # 3. Small 2-surface low-risk bugfix (2 files, risk_score = 2+10+4 = 16 < 26) -> PASS, adr_required=False
            base3 = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _write_files_and_commit(
                repo,
                {
                    "server/netlog/ingest.py": "def ingest(x):\n    return x + 3\n",
                    "client-ref/src/App.tsx": "export const App = () => 3;\n",
                },
                "fix: small 2-surface sync fix",
            )
            p3 = _run_wave_guard(["--repo", str(repo), "--base", base3, "--head", "HEAD", "--json"])
            self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
            self.assertFalse(json.loads(p3.stdout)["adr_required"])

            # 4. Test-only / doc-only commit -> PASS, adr_required=False
            base4 = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _write_files_and_commit(
                repo,
                {
                    "coo/scripts/test_small.py": "def test_x():\n    assert 1 + 1 == 2\n",
                    "README.md": "# updated\n",
                },
                "test: add unit test and readme tweak",
            )
            p4 = _run_wave_guard(["--repo", str(repo), "--base", base4, "--head", "HEAD", "--json"])
            self.assertEqual(p4.returncode, 0, p4.stdout + p4.stderr)
            self.assertFalse(json.loads(p4.stdout)["adr_required"])

    def test_new_guard_and_new_subsystem_blocked_without_adr_and_pass_with_adr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-adr-guard-") as td:
            repo = pathlib.Path(td)
            base = self._init_adr_repo(repo)

            # Adding a new guard WITHOUT updating docs/DECISIONS.md -> BLOCKED (rc=1)
            _write_files_and_commit(
                repo,
                {"coo/scripts/check-custom-guard.py": "#!/usr/bin/env python3\nprint('guard')\n"},
                "feat: add new guard without ADR",
            )
            p_fail = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            p_fail_txt = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD"])
            self.assertEqual(p_fail.returncode, 1)
            j_fail = json.loads(p_fail.stdout)
            self.assertFalse(j_fail["ok"])
            self.assertTrue(j_fail["adr_required"])
            self.assertFalse(j_fail["adr_satisfied"])
            self.assertTrue(any(v.startswith("missing_adr:") for v in j_fail["violations"]))
            self.assertIn("docs/DECISIONS.md", p_fail_txt.stdout)

            # Updating docs/DECISIONS.md with a new entry -> PASSES cleanly!
            _write_files_and_commit(
                repo,
                {"docs/DECISIONS.md": "# Decisions\n\n### 2027-01-02 — Custom Guard\n- Decision: add check-custom-guard\n"},
                "docs: record custom guard ADR",
            )
            p_pass = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_pass.returncode, 0, p_pass.stdout + p_pass.stderr)
            j_pass = json.loads(p_pass.stdout)
            self.assertTrue(j_pass["ok"])
            self.assertTrue(j_pass["adr_required"])
            self.assertTrue(j_pass["adr_satisfied"])
            self.assertEqual(j_pass["adr_files_updated"], ["docs/DECISIONS.md"])

        # Also works when repo tracks docs/adr/ADR-*.md and adds a new subsystem/crate!
        with tempfile.TemporaryDirectory(prefix="wave-adr-sub-") as td:
            repo = pathlib.Path(td)
            base = self._init_adr_repo(repo, adr_path="docs/adr/ADR-0001-baseline.md")

            _write_files_and_commit(
                repo,
                {"coo/rust/pure-audit/src/lib.rs": "pub fn audit() -> bool { true }\n"},
                "feat: add new rust crate without ADR",
            )
            p_sub_fail = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_sub_fail.returncode, 1)
            j_sf = json.loads(p_sub_fail.stdout)
            self.assertTrue(any("new_subsystem:coo/rust/pure-audit" in v for v in j_sf["violations"]))

            # Adding docs/adr/ADR-0002-pure-audit.md satisfies ADR requirement!
            _write_files_and_commit(
                repo,
                {"docs/adr/ADR-0002-pure-audit.md": "# ADR-0002: pure-audit crate\n\nDecision: isolate audit.\n"},
                "docs: add ADR-0002 for pure-audit",
            )
            p_sub_ok = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_sub_ok.returncode, 0, p_sub_ok.stdout + p_sub_ok.stderr)
            j_so = json.loads(p_sub_ok.stdout)
            self.assertTrue(j_so["ok"])
            self.assertEqual(j_so["adr_files_updated"], ["docs/adr/ADR-0002-pure-audit.md"])

        # Canonical schema ADR JSON (`docs/adr/ADR-*.json`): valid substantive JSON satisfies ADR gate
        # and is excluded from prod_files; dummy/stub JSON fails closed!
        with tempfile.TemporaryDirectory(prefix="wave-adr-json-") as td:
            repo = pathlib.Path(td)
            base_adr = json.dumps(
                {
                    "schema_version": "1.0",
                    "id": "ADR-0001",
                    "slug": "baseline-adr",
                    "decision": "Keep structured JSON ADRs under docs/adr for deterministic checks.",
                    "tradeoff_why": "Schema validation avoids drift versus freeform prose files.",
                },
                indent=2,
            ) + "\n"
            base = self._init_adr_repo(repo, adr_path="docs/adr/ADR-0001-baseline-adr.json")
            _write_files_and_commit(
                repo,
                {"docs/adr/ADR-0001-baseline-adr.json": base_adr},
                "docs: seed canonical json adr",
                include_rationale=False,
            )
            base = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Dummy/non-substantive ADR JSON must NOT satisfy ADR gate
            _write_files_and_commit(
                repo,
                {
                    "coo/rust/pure-new/src/lib.rs": "pub fn run() -> bool { true }\n",
                    "docs/adr/ADR-0002-dummy.json": '{"note": "not a valid adr decision placeholder text here"}\n',
                },
                "feat: add crate with dummy adr json",
            )
            p_dummy = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_dummy.returncode, 1, p_dummy.stdout + p_dummy.stderr)
            j_dum = json.loads(p_dummy.stdout)
            self.assertEqual(j_dum["prod_files"], 1, "ADR JSON must be excluded from prod_files")
            self.assertFalse(j_dum["adr_satisfied"])

            # Vacuous / boilerplate / template-placeholder ADR JSON fields must NOT satisfy ADR gate
            for label, dec_s, tw_s in [
                ("dots", "." * 24, "." * 24),
                ("low_entropy", "a" * 24, "b" * 24),
                ("placeholder", "Adopt <new mechanism here> for service", "Avoids <legacy downside here> cleanly"),
                ("boilerplate", "TODO: fill in concrete decision later", "TBD: explain trade-off and rationale later"),
            ]:
                vacuous = json.dumps(
                    {
                        "schema_version": "1.0",
                        "id": "ADR-0002",
                        "slug": "pure-new-crate",
                        "decision": dec_s,
                        "tradeoff_why": tw_s,
                    },
                    indent=2,
                ) + "\n"
                _write_files_and_commit(
                    repo,
                    {"docs/adr/ADR-0002-dummy.json": vacuous},
                    f"docs: vacuous json adr ({label})",
                    include_rationale=False,
                )
                p_vac = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
                self.assertEqual(p_vac.returncode, 1, f"vacuous JSON ADR ({label}) bypassed gate!")
                self.assertFalse(json.loads(p_vac.stdout)["adr_satisfied"], label)

            # Substantive canonical ADR JSON satisfies ADR gate cleanly!
            good_adr = json.dumps(
                {
                    "schema_version": "1.0",
                    "id": "ADR-0002",
                    "slug": "pure-new-crate",
                    "decision": "Introduce pure-new zero-dependency crate with fail-closed validation.",
                    "tradeoff_why": "Avoids third-party crate bloat while keeping runtime verification under 5ms.",
                },
                indent=2,
            ) + "\n"
            _write_files_and_commit(
                repo,
                {"docs/adr/ADR-0002-dummy.json": good_adr},
                "docs: add substantive canonical ADR JSON",
                include_rationale=False,
            )
            p_good = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_good.returncode, 0, p_good.stdout + p_good.stderr)
            j_gd = json.loads(p_good.stdout)
            self.assertTrue(j_gd["ok"])
            self.assertEqual(j_gd["prod_files"], 1)
            self.assertEqual(j_gd["adr_files_updated"], ["docs/adr/ADR-0002-dummy.json"])

    def test_adr_critical_churn_boundary_299_vs_300_and_deletion_does_not_satisfy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-adr-crit-") as td:
            repo = pathlib.Path(td)
            base = self._init_adr_repo(repo)

            # 299 total churn lines on critical auth.py -> PASS (below 300 threshold)
            body_297 = "def verify(tok):\n    return bool(tok)\n" + "".join(f"c_{i} = {i}\n" for i in range(299))
            _write_files_and_commit(repo, {"server/netlog/auth.py": body_297}, "feat: 299-line auth update")
            p_299 = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_299.returncode, 0, p_299.stdout + p_299.stderr)
            self.assertFalse(json.loads(p_299.stdout)["adr_required"])

            # +1 line -> 300 churn lines on critical auth.py -> BLOCKED (missing_adr)
            _write_files_and_commit(repo, {"server/netlog/auth.py": body_297 + "c_last = 1\n"}, "feat: 300-line auth update")
            p_300 = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_300.returncode, 1)
            self.assertTrue(any("critical_surface_churn" in v for v in json.loads(p_300.stdout)["violations"]))

            # Shrinking docs/DECISIONS.md (0 added lines) must NOT satisfy ADR gate!
            _write_files_and_commit(repo, {"docs/DECISIONS.md": "# Decisions\n"}, "chore: trim decisions")
            p_trim = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_trim.returncode, 1)
            self.assertEqual(json.loads(p_trim.stdout)["adr_files_updated"], [])

            # Mutation check via module API: raising adr_critical_churn flips FAIL -> PASS
            mod = _load_wave_guard_module()
            ok_rat = [{"commit": "unit", "decision": "keep focused", "tradeoff_why": "avoid coupling"}]
            crit_entry = [mod.make_file_entry("server/netlog/auth.py", 300, status="M")]
            self.assertFalse(mod.evaluate_blast_radius(crit_entry, [], [], repo_has_adr=True, adr_files_updated=[], rationale_commits=ok_rat)["ok"])
            self.assertTrue(
                mod.evaluate_blast_radius(crit_entry, [], [], repo_has_adr=True, adr_files_updated=[], adr_critical_churn=9999, rationale_commits=ok_rat)["ok"]
            )

    def test_adr_blank_whitespace_comment_and_deletion_bypasses_blocked(self) -> None:
        spoof_appends = [
            ("blank_lines", "\n\n\n\n"),
            ("whitespace_only", "    \t   \n   \n"),
            ("html_comment", "<!-- placeholder comment with many words to try spoofing -->\n"),
            ("multiline_html_comment", "<!--\nDecision: spoof inside html comment\nTrade-off: spoof\n-->\n"),
            ("markdown_punct", "---\n### \n- \n> \n```\n```\n"),
            ("low_entropy_chars", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"),
        ]
        for label, extra in spoof_appends:
            with tempfile.TemporaryDirectory(prefix=f"wave-adr-spoof-{label}-") as td:
                repo = pathlib.Path(td)
                base = self._init_adr_repo(repo)
                orig_adr = (repo / "docs/DECISIONS.md").read_text(encoding="utf-8")
                _write_files_and_commit(
                    repo,
                    {
                        "coo/scripts/check-spoof-guard.py": "#!/usr/bin/env python3\nprint('ok')\n",
                        "docs/DECISIONS.md": orig_adr + extra,
                    },
                    f"feat: try {label} ADR spoof",
                )
                p = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
                self.assertEqual(p.returncode, 1, f"ADR spoof {label} should fail: {p.stdout}")
                j = json.loads(p.stdout)
                self.assertEqual(j["adr_files_updated"], [], f"ADR spoof {label} counted as update: {j}")
                self.assertTrue(any(v.startswith("missing_adr:") for v in j["violations"]))

        # Deleting docs/DECISIONS.md in the same push must NOT disable repo_has_adr!
        with tempfile.TemporaryDirectory(prefix="wave-adr-delete-") as td:
            repo = pathlib.Path(td)
            base = self._init_adr_repo(repo)
            (repo / "docs/DECISIONS.md").unlink()
            _write_files_and_commit(
                repo,
                {"coo/scripts/check-del-guard.py": "#!/usr/bin/env python3\nprint('ok')\n"},
                "feat: delete DECISIONS.md while adding guard",
            )
            p_del = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_del.returncode, 1, p_del.stdout + p_del.stderr)
            j_del = json.loads(p_del.stdout)
            self.assertTrue(j_del["repo_has_adr"])
            self.assertTrue(j_del["adr_required"])
            self.assertFalse(j_del["adr_satisfied"])
            self.assertTrue(any(v.startswith("missing_adr:") for v in j_del["violations"]))


class TestDecisionAndTradeoffRationaleGate(unittest.TestCase):
    def _seed_repo(self, repo: pathlib.Path, *, with_adr: bool = True) -> str:
        _init_git_repo(repo)
        files = {"server/netlog/ingest.py": "def run():\n    return 1\n"}
        if with_adr:
            files["docs/DECISIONS.md"] = "# Decisions\n"
        return _write_files_and_commit(repo, files, "chore: seed baseline")

    def test_small_prod_commit_with_en_or_zh_decision_and_tradeoff_passes_without_adr_nag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-rat-pos-") as td:
            repo = pathlib.Path(td)
            base = self._seed_repo(repo, with_adr=True)

            # English Decision + Trade-off & why -> PASS, no ADR file needed
            _write_files_and_commit(
                repo,
                {"server/netlog/ingest.py": "def run():\n    return 2\n"},
                "fix: clamp retry window\n\nDecision: cap retries at 3 attempts\nTrade-off & why: prevents tight retry loops vs unbounded backoff",
                include_rationale=False,
            )
            p_en = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_en.returncode, 0, p_en.stdout + p_en.stderr)
            j_en = json.loads(p_en.stdout)
            self.assertTrue(j_en["ok"])
            self.assertTrue(j_en["rationale_required"])
            self.assertTrue(j_en["rationale_satisfied"])
            self.assertFalse(j_en["adr_required"])
            self.assertEqual(len(j_en["rationale_commits"]), 1)

            # Traditional Chinese 決議 + 取捨 -> PASS, no ADR file needed
            base2 = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _write_files_and_commit(
                repo,
                {"server/netlog/ingest.py": "def run():\n    return 3\n"},
                "fix: timeout cap\n\n決議：把單次重試上限鎖在三秒\n取捨：寧可快速失敗也不要拖慢整個佇列",
                include_rationale=False,
            )
            p_zh = _run_wave_guard(["--repo", str(repo), "--base", base2, "--head", "HEAD", "--json"])
            self.assertEqual(p_zh.returncode, 0, p_zh.stdout + p_zh.stderr)
            j_zh = json.loads(p_zh.stdout)
            self.assertTrue(j_zh["ok"])
            self.assertTrue(j_zh["rationale_satisfied"])
            self.assertFalse(j_zh["adr_required"])

            # Bare 1-line commit message STILL PASSES when docs/DECISIONS.md is updated in the same push!
            base3 = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _write_files_and_commit(
                repo,
                {
                    "server/netlog/ingest.py": "def run():\n    return 4\n",
                    "docs/DECISIONS.md": "# Decisions\n\n### 2027-01-02 — Retries\n- Decision: return 4\n",
                },
                "fix stuff",
                include_rationale=False,
            )
            p_adr = _run_wave_guard(["--repo", str(repo), "--base", base3, "--head", "HEAD", "--json"])
            self.assertEqual(p_adr.returncode, 0, p_adr.stdout + p_adr.stderr)
            self.assertTrue(json.loads(p_adr.stdout)["rationale_satisfied"])

    def test_bare_prod_commit_or_incomplete_rationale_is_blocked_with_remediation(self) -> None:
        bad_msgs = [
            "fix stuff",
            "fix: only decision\n\nDecision: clamp timeout to 30 seconds",
            "fix: only why\n\nTrade-off & why: avoids stalling the event loop",
            "fix: empty markers\n\nDecision:   \nTrade-off:   ",
            "fix: stub markers\n\nDecision: ok\nWhy: todo",
            "fix: low entropy en\n\nDecision: aaaaaa\nWhy: bbbbbb",
            "fix: low entropy zh\n\n決議：哈哈哈哈\n原因：呵呵呵呵",
            "fix: repeated word\n\nDecision: foo foo foo\nWhy: bar bar bar",
            "fix: template placeholder\n\nDecision: <what was chosen>\nTrade-off & why: <why this won>",
        ]
        for msg in bad_msgs:
            with tempfile.TemporaryDirectory(prefix="wave-rat-neg-") as td:
                repo = pathlib.Path(td)
                base = self._seed_repo(repo, with_adr=True)
                _write_files_and_commit(
                    repo,
                    {"server/netlog/ingest.py": "def run():\n    return 99\n"},
                    msg,
                    include_rationale=False,
                )
                p_j = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
                p_t = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD"])
                self.assertEqual(p_j.returncode, 1, f"msg {msg!r} should be blocked: {p_j.stdout}")
                j = json.loads(p_j.stdout)
                self.assertFalse(j["ok"])
                self.assertTrue(j["rationale_required"])
                self.assertFalse(j["rationale_satisfied"])
                self.assertTrue(any(v.startswith("missing_decision_rationale:") for v in j["violations"]))
                self.assertIn("Decision:", p_t.stdout)
                self.assertIn("Trade-off", p_t.stdout)

    def test_pure_test_or_docs_commit_passes_without_rationale_and_mutation_flips_verdict(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-rat-exempt-") as td:
            repo = pathlib.Path(td)
            base = self._seed_repo(repo, with_adr=True)
            _write_files_and_commit(
                repo,
                {"README.md": "# docs tweak\n", "coo/scripts/test_bare.py": "def test_ok():\n    assert 2 + 2 == 4\n"},
                "test: bare test and docs commit",
                include_rationale=False,
            )
            p = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            j = json.loads(p.stdout)
            self.assertTrue(j["ok"])
            self.assertFalse(j["rationale_required"])

        # Architectural push WITH commit rationale STILL requires ADR file unless Wave-Scope override is given!
        with tempfile.TemporaryDirectory(prefix="wave-rat-arch-") as td:
            repo = pathlib.Path(td)
            base = self._seed_repo(repo, with_adr=True)
            _write_files_and_commit(
                repo,
                {"coo/scripts/check-brand-new.py": "#!/usr/bin/env python3\nprint('ok')\n"},
                "feat: add new guard\n\nDecision: enforce new invariant\nTrade-off & why: fail-closed check over prose",
                include_rationale=False,
            )
            p_arch = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p_arch.returncode, 1)
            j_arch = json.loads(p_arch.stdout)
            self.assertTrue(j_arch["rationale_satisfied"])
            self.assertTrue(j_arch["adr_required"])
            self.assertFalse(j_arch["adr_satisfied"])
            self.assertTrue(any(v.startswith("missing_adr:") for v in j_arch["violations"]))

        # Mutation check on require_rationale
        mod = _load_wave_guard_module()
        entry = [mod.make_file_entry("server/netlog/ingest.py", 4, status="M")]
        self.assertFalse(mod.evaluate_blast_radius(entry, [], [], rationale_commits=[], require_rationale=True)["ok"])
        self.assertTrue(mod.evaluate_blast_radius(entry, [], [], rationale_commits=[], require_rationale=False)["ok"])

    def test_merge_commit_with_decision_rationale_receives_credit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wave-rat-merge-") as td:
            repo = pathlib.Path(td)
            base = self._seed_repo(repo, with_adr=True)
            _git(repo, "checkout", "-b", "feat-merge")
            _write_files_and_commit(
                repo,
                {"server/netlog/ingest.py": "def run():\n    return 42\n"},
                "wip: branch change",
                include_rationale=False,
            )
            _git(repo, "checkout", "main")
            _git(
                repo,
                "merge",
                "--no-ff",
                "feat-merge",
                "-m",
                "Merge branch 'feat-merge'\n\nDecision: return 42 for explicit sentinel\nTrade-off & why: deterministic constant beats implicit zero",
            )
            p = _run_wave_guard(["--repo", str(repo), "--base", base, "--head", "HEAD", "--json"])
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            j = json.loads(p.stdout)
            self.assertTrue(j["ok"])
            self.assertTrue(j["rationale_satisfied"])
            self.assertEqual(len(j["rationale_commits"]), 1)


class TestPrePushHookWiring(unittest.TestCase):
    def _setup_hook_sandbox(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, dict[str, str]]:
        import shutil

        bare = root / "origin.git"
        work = root / "work"
        _git(root, "init", "--bare", str(bare))
        work.mkdir()
        _init_git_repo(work)
        _git(work, "remote", "add", "origin", str(bare))

        scripts_dir = work / "coo/scripts"
        scripts_dir.mkdir(parents=True, exist_ok=True)
        for name in ("pre-push", "check-test-ratchet.py", "check-wave-guard.py"):
            shutil.copy2(REPO_ROOT / "coo/scripts" / name, scripts_dir / name)
        (scripts_dir / "ops-eval.py").write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        stub_pure = root / "pure-stub"
        stub_pure.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        stub_pure.chmod(0o755)
        stub_fsm = root / "pure-fsm-stub"
        stub_fsm.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        stub_fsm.chmod(0o755)

        _git(work, "add", "-A")
        _git(work, "commit", "-m", "chore: install hook sandbox")
        _git(work, "push", "-u", "origin", "main")
        env = {**os.environ, "PURE_BIN": str(stub_pure), "PURE_FSM_BIN": str(stub_fsm)}
        return work, bare, env

    def test_pre_push_invokes_wave_guard_fail_closed(self) -> None:
        self.assertTrue(PRE_PUSH_PATH.is_file(), f"missing {PRE_PUSH_PATH}")
        txt = PRE_PUSH_PATH.read_text(encoding="utf-8")
        invocations = [
            ln.strip()
            for ln in txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and "check-wave-guard.py" in ln
        ]
        self.assertGreaterEqual(len(invocations), 2, f"expected pre-push stdin + fallback wave-guard calls, got {invocations}")
        for ln in invocations:
            self.assertNotIn("--warn", ln, f"wave guard in pre-push must be fail-closed: {ln}")
            self.assertNotIn("|| true", ln, f"wave guard in pre-push must not swallow failure: {ln}")
        syn = subprocess.run(["bash", "-n", str(PRE_PUSH_PATH)], text=True, capture_output=True, timeout=10)
        self.assertEqual(syn.returncode, 0, syn.stderr)

    def test_pre_push_handles_branch_deletion_tag_push_and_new_multicommit_branch(self) -> None:
        zero_sha = "0" * 40
        with tempfile.TemporaryDirectory(prefix="pre-push-e2e-") as td:
            root = pathlib.Path(td)
            work, _bare, env = self._setup_hook_sandbox(root)
            hook = work / "coo/scripts/pre-push"
            origin_main_sha = _git(work, "rev-parse", "origin/main").stdout.strip()

            _git(work, "checkout", "-b", "old-branch")
            _write_files_and_commit(
                work,
                {"server/netlog/old.py": "x = 1\n"},
                "bare historical commit",
                include_rationale=False,
            )
            old_sha = _git(work, "rev-parse", "HEAD").stdout.strip()
            _git(work, "tag", "v0.1.0", old_sha)
            _git(work, "checkout", "main")

            # Add an unpushed FAILING commit on main to prove branch deletion does NOT fall through to @{u}..HEAD!
            _write_files_and_commit(
                work,
                {"server/netlog/unpushed.py": "y = 1\n"},
                "bare unpushed main commit",
                include_rationale=False,
            )

            # 1. Branch deletion stdin -> MUST exit 0 (no fallthrough).
            p_del = subprocess.run(
                ["bash", str(hook)],
                cwd=str(work),
                input=f"(delete) {zero_sha} refs/heads/old-branch {old_sha}\n",
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(p_del.returncode, 0, f"branch deletion fell through: {p_del.stdout}\n{p_del.stderr}")

            # 2. Tag push stdin -> MUST exit 0 (historical tagged commit skipped).
            p_tag = subprocess.run(
                ["bash", str(hook)],
                cwd=str(work),
                input=f"refs/tags/v0.1.0 {old_sha} refs/tags/v0.1.0 {zero_sha}\n",
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(p_tag.returncode, 0, f"tag push blocked: {p_tag.stdout}\n{p_tag.stderr}")

            # 3. New multi-commit branch with no @{u}: 3 commits across 3 surfaces (9 prod files total;
            #    only merge-base..HEAD catches the combined entanglement, not HEAD~1..HEAD!).
            _git(work, "checkout", "-b", "new-mega-branch", origin_main_sha)
            _write_files_and_commit(
                work,
                {"tests/test_mega.py": "def test_m():\n    assert 1 + 1 == 2\n"},
                "test: lock mega branch",
                include_rationale=False,
            )
            _write_files_and_commit(
                work,
                {f"server/netlog/m{i}.py": "a = 1\n" for i in range(3)}
                | {f"client-ref/src/m{i}.ts": "export const b = 1;\n" for i in range(3)},
                "feat: server and client slice",
            )
            _write_files_and_commit(
                work,
                {f"server/ops/m{i}.sh": "echo 1\n" for i in range(3)},
                "feat: ops slice",
            )
            branch_head = _git(work, "rev-parse", "HEAD").stdout.strip()
            p_new = subprocess.run(
                ["bash", str(hook)],
                cwd=str(work),
                input=f"refs/heads/new-mega-branch {branch_head} refs/heads/new-mega-branch {zero_sha}\n",
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(p_new.returncode, 1, f"new multi-commit branch should fail across merge-base..HEAD: {p_new.stdout}\n{p_new.stderr}")
            self.assertIn("cross_subsystem_entanglement", p_new.stdout)


if __name__ == "__main__":
    unittest.main()
