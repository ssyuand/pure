use pure_common::json;
use pure_guards::ci_pins::{self, Violation};
use pure_guards::worktree_isolation::{self, Finding};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const GOOD_WORKFLOW: &str = r#"name: CI
on: [push]
jobs:
  linux:
    runs-on: ubuntu-26.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          persist-credentials: false
      - uses: ./local-action
      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # v1
        with:
          toolchain: "1.93.1"
          components: clippy
      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0
        with:
          python-version: "3.14"
      - name: Single-line test
        run: cargo test --offline --locked --workspace
      - name: Multi-line build & clippy
        run: |
          # cargo test --workspace (comment ignored)
          echo "cargo build --release"
          cargo clippy --offline --locked --workspace --all-targets --no-deps -- -D warnings
          cargo build --offline --locked --release \
            --manifest-path coo/rust/Cargo.toml -p pure-cli
  macos:
    runs-on:
      - macos-26
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
      - run: cargo test --offline --locked --workspace
"#;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("pure repo root")
        .to_path_buf()
}

fn pure_guards_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pure-guards"))
}

fn run_bin(bin: &Path, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()))
}

fn run_py(script: &Path, args: &[&str]) -> Output {
    Command::new("python3")
        .arg(script)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn python3 {}: {e}", script.display()))
}

fn git_ok(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).expect("mkdir repo");
    git_ok(repo, &["init", "--template=", "-b", "main", "-q"]);
    git_ok(repo, &["config", "user.name", "Test"]);
    git_ok(repo, &["config", "user.email", "test@example.invalid"]);
}

fn rules(violations: &[Violation]) -> Vec<String> {
    violations.iter().map(|v| v.rule.clone()).collect()
}

// Assemble live-state fixture strings dynamically so this test file itself stays 100% clean
// under both Python and Rust worktree-isolation scans.
fn fx_chief_discord(prefix: &str, suffix: &str) -> String {
    format!("{prefix}.local/share/{}{suffix}", "chief-discord")
}

fn fx_chief_dir(prefix: &str, suffix: &str) -> String {
    format!("{prefix}.local/share/{}{suffix}", "chief")
}

fn fx_pure_state(prefix: &str, sub: &str) -> String {
    format!("{prefix}.local/state/{sub}")
}

fn fx_pure_cfg(prefix: &str, suffix: &str) -> String {
    format!("{prefix}.config/{}{suffix}", "pure")
}

fn fx_host_port(host: &str, port: &str) -> String {
    format!("{host}:{port}")
}

fn fx_bare_port(port: &str) -> String {
    format!(":{port}")
}

fn fx_webhook(domain: &str, id: &str, tok: &str) -> String {
    format!("https://{domain}/api/{}/{id}/{tok}", "webhooks")
}

// ===========================================================================
// 1. check-ci-pins unit, mutation, regression & fail-closed tests
//    (100% coverage of coo/scripts/test_ci_pins.py + security hardening)
// ===========================================================================

#[test]
fn ci_pins_valid_workflow_passes() {
    let violations = ci_pins::check_workflow_text(GOOD_WORKFLOW, "ci.yml");
    assert_eq!(violations, Vec::new());
}

#[test]
fn ci_pins_rejects_unpinned_action_refs() {
    let bad_uses = [
        "actions/checkout@v4",
        "actions/checkout@v4.4.0",
        "dtolnay/rust-toolchain@stable",
        "actions/checkout@main",
        "actions/checkout@D23441A48E516B6C34AEA4FA41551A30E30AF803", // uppercase
        "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af80",  // 39 hex
        "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803a", // 41 hex
        "actions/checkout",                                         // no ref
        "owner/repo/subpath@v1",
    ];
    for r in bad_uses {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - uses: {r}\n");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(
            rules(&v).contains(&"unpinned-action".to_string()),
            "ref={r} got={v:?}"
        );
    }
}

#[test]
fn ci_pins_rejects_unpinned_docker_action() {
    let bad_docker = [
        "docker://alpine:latest",
        "docker://alpine@sha256:0123456789abcdef",
        "docker://alpine@sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
    ];
    for r in bad_docker {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - uses: {r}\n");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(
            rules(&v).contains(&"unpinned-docker".to_string()),
            "docker ref={r} got={v:?}"
        );
    }
}

#[test]
fn ci_pins_rejects_mutable_latest_runners_and_allows_expressions() {
    let bad_runs_on = [
        "runs-on: ubuntu-latest",
        "runs-on: macos-latest",
        "runs-on: windows-latest",
        "runs-on: macos-latest-large",
        "runs-on: [ubuntu-latest, self-hosted]",
        "runs-on:\n      - macos-latest",
        "runs-on: 'ubuntu-latest' # comment",
        "runs-on: UBUNTU-LATEST",
    ];
    for snippet in bad_runs_on {
        let wf = format!("jobs:\n  j:\n    {snippet}\n    steps:\n      - run: echo ok\n");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(
            rules(&v).contains(&"mutable-runner".to_string()),
            "snippet={snippet} got={v:?}"
        );
    }
    let expr_wf = "jobs:\n  j:\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: echo ok\n";
    assert_eq!(ci_pins::check_workflow_text(expr_wf, "ok.yml"), Vec::new());
}

#[test]
fn ci_pins_rejects_unpinned_rust_toolchain() {
    let sha = "d915a31d3cb64096b97269d1c7dd6373c82e7d31";
    let cases = [
        format!("- uses: dtolnay/rust-toolchain@{sha}\n"),
        format!("- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          components: clippy\n"),
        format!("- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: stable\n"),
        format!("- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: \"nightly\"\n"),
        format!("- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: beta\n"),
        format!("- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: \"1.93\"\n"),
        format!("- uses: dtolnay/rust-toolchain@{sha}\n        with:\n          toolchain: \"stable minus 1 releases\"\n"),
    ];
    for step in &cases {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      {step}");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(
            rules(&v).contains(&"unpinned-rust-toolchain".to_string()),
            "step={step:?} got={v:?}"
        );
    }
}

#[test]
fn ci_pins_rejects_unpinned_python_version() {
    let sha = "ece7cb06caefa5fff74198d8649806c4678c61a1";
    let cases = [
        format!("- uses: actions/setup-python@{sha}\n"),
        format!("- uses: actions/setup-python@{sha}\n        with:\n          python-version: \"3.x\"\n"),
        format!("- uses: actions/setup-python@{sha}\n        with:\n          python-version: latest\n"),
    ];
    for step in &cases {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      {step}");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(
            rules(&v).contains(&"unpinned-python-version".to_string()),
            "step={step:?} got={v:?}"
        );
    }
    let ok_3part = format!(
        "jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - uses: actions/setup-python@{sha}\n        with:\n          python-version: \"3.14.2\"\n"
    );
    assert_eq!(ci_pins::check_workflow_text(&ok_3part, "ok.yml"), Vec::new());
}

#[test]
fn ci_pins_rejects_missing_cargo_locked_and_ignores_comments() {
    let bad_runs = [
        "run: cargo test --offline --workspace",
        "run: cargo clippy --offline --workspace -- -D warnings",
        "run: cargo build --offline --release --manifest-path coo/rust/Cargo.toml",
        "run: |\n          echo start && cargo test --offline --workspace",
        "run: cargo test --offline -- --locked",
        "run: |\n          CARGO_TERM_COLOR=always cargo build --release",
    ];
    for snippet in bad_runs {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - {snippet}\n");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(
            rules(&v).contains(&"missing-cargo-locked".to_string()),
            "snippet={snippet} got={v:?}"
        );
    }

    let ok_wf = concat!(
        "jobs:\n",
        "  j:\n",
        "    runs-on: ubuntu-26.04\n",
        "    steps:\n",
        "      - run: |\n",
        "          # cargo test --workspace\n",
        "          echo \"cargo build --release\"\n",
        "          echo ok # uses: actions/checkout@v4\n",
    );
    assert_eq!(ci_pins::check_workflow_text(ok_wf, "ok.yml"), Vec::new());
}

#[test]
fn ci_pins_mutations_all_detected() {
    assert_eq!(ci_pins::check_workflow_text(GOOD_WORKFLOW, "ci.yml"), Vec::new());
    let mutations = [
        (
            "action-tag",
            "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
            "actions/checkout@v6",
            "unpinned-action",
        ),
        (
            "ubuntu-latest",
            "runs-on: ubuntu-26.04",
            "runs-on: ubuntu-latest",
            "mutable-runner",
        ),
        ("macos-latest", "- macos-26", "- macos-latest", "mutable-runner"),
        (
            "rust-stable",
            "toolchain: \"1.93.1\"",
            "toolchain: stable",
            "unpinned-rust-toolchain",
        ),
        (
            "python-wild",
            "python-version: \"3.14\"",
            "python-version: \"3.x\"",
            "unpinned-python-version",
        ),
        (
            "cargo-test-unlocked",
            "cargo test --offline --locked --workspace",
            "cargo test --offline --workspace",
            "missing-cargo-locked",
        ),
        (
            "cargo-clippy-unlocked",
            "cargo clippy --offline --locked --workspace",
            "cargo clippy --offline --workspace",
            "missing-cargo-locked",
        ),
        (
            "cargo-build-unlocked",
            "cargo build --offline --locked --release",
            "cargo build --offline --release",
            "missing-cargo-locked",
        ),
    ];
    for (name, old, new, expected_rule) in mutations {
        assert!(GOOD_WORKFLOW.contains(old), "missing needle for {name}");
        let mutated = GOOD_WORKFLOW.replacen(old, new, 1);
        let v = ci_pins::check_workflow_text(&mutated, "ci.yml");
        assert!(
            rules(&v).contains(&expected_rule.to_string()),
            "mutation={name} got={v:?}"
        );
    }
}

#[test]
fn ci_pins_review_regressions() {
    // 1. Quoted single-line run
    for step in [
        "- run: \"cargo test --offline --workspace\"\n",
        "- run: 'cargo test --offline --workspace'\n",
    ] {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      {step}");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(rules(&v).contains(&"missing-cargo-locked".to_string()), "{v:?}");
    }

    // 2. Step key indent on dash line
    for step in [
        "      - with:\n          toolchain: \"1.93.1\"\n        uses: dtolnay/rust-toolchain@stable\n",
        "      -  with:\n           toolchain: \"1.93.1\"\n         uses: dtolnay/rust-toolchain@stable\n",
        "      - run: |\n          cargo test --offline --locked --workspace\n        uses: dtolnay/rust-toolchain@stable\n",
    ] {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n{step}");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(rules(&v).contains(&"unpinned-action".to_string()), "{v:?}");
    }

    // 3. Zero-indent runs-on sequence
    let zero_indent = "jobs:\n  j:\n    runs-on:\n    - ubuntu-latest\n    steps:\n      - run: echo ok\n";
    assert!(rules(&ci_pins::check_workflow_text(zero_indent, "bad.yml")).contains(&"mutable-runner".to_string()));

    // 4. Folded & indented block scalars
    for snippet in [
        "run: >\n          cargo\n          test --offline --workspace\n",
        "run: >-\n          cargo\n          test --offline --workspace\n",
        "run: |2\n          cargo test --offline --workspace\n",
        "run: |-2\n          cargo clippy --offline --workspace\n",
        "run: >2\n          cargo\n          build --offline --release\n",
    ] {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - {snippet}");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(rules(&v).contains(&"missing-cargo-locked".to_string()), "{snippet} -> {v:?}");
    }
    let good_folded = concat!(
        "jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n",
        "      - run: >\n",
        "          cargo test\n",
        "          --offline --locked --workspace\n",
    );
    assert_eq!(ci_pins::check_workflow_text(good_folded, "ok.yml"), Vec::new());

    // 5. Shell compound syntax and cargo global --locked
    for snippet in [
        "run: if true; then cargo test --offline --workspace; fi",
        "run: \"{ cargo test --offline --workspace; }\"",
        "run: (cargo test --offline --workspace)",
        "run: |\n          if true; then\n            cargo test --offline --workspace\n          fi",
        "run: |\n          { cargo build --offline --release; }",
        "run: |\n          (cargo clippy --offline --workspace -- -D warnings)",
        "run: cargo -Z unstable-options test --offline --workspace",
    ] {
        let wf = format!("jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n      - {snippet}\n");
        let v = ci_pins::check_workflow_text(&wf, "bad.yml");
        assert!(rules(&v).contains(&"missing-cargo-locked".to_string()), "{snippet} -> {v:?}");
    }
    let good_global = concat!(
        "jobs:\n  j:\n    runs-on: ubuntu-26.04\n    steps:\n",
        "      - run: cargo --locked test --offline --workspace\n",
        "      - run: cargo -Z unstable-options --locked build --offline\n",
    );
    assert_eq!(ci_pins::check_workflow_text(good_global, "ok.yml"), Vec::new());
}

#[test]
fn ci_pins_fail_closed_security_and_empty_dirs() {
    // Missing .github/workflows
    let td_missing = TempDir::new("ci-pins-missing");
    assert!(rules(&ci_pins::check_repo(td_missing.path())).contains(&"no-workflows".to_string()));

    // Existing empty .github/workflows
    let td_empty = TempDir::new("ci-pins-empty");
    fs::create_dir_all(td_empty.path().join(".github/workflows")).unwrap();
    assert!(rules(&ci_pins::check_repo(td_empty.path())).contains(&"no-workflows".to_string()));

    // Invalid UTF-8, NUL byte, directory named *.yml, deterministic ordering
    let td_bad = TempDir::new("ci-pins-badfiles");
    let wf_dir = td_bad.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(wf_dir.join("a_bad_utf8.yml"), [0xff, 0xfe, b'\n']).unwrap();
    fs::write(wf_dir.join("b_nul.yml"), b"jobs:\n  j:\0\n").unwrap();
    fs::create_dir_all(wf_dir.join("c_dir.yaml")).unwrap();
    let v = ci_pins::check_repo(td_bad.path());
    let r = rules(&v);
    assert_eq!(r, vec!["invalid-utf8", "malformed-workflow", "unreadable-workflow"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlink escape on workflow file
        let td_esc = TempDir::new("ci-pins-symlink");
        let outside = td_esc.path().join("outside.yml");
        fs::write(&outside, GOOD_WORKFLOW).unwrap();
        let repo = td_esc.path().join("repo");
        let wfd = repo.join(".github/workflows");
        fs::create_dir_all(&wfd).unwrap();
        symlink(&outside, wfd.join("escape.yml")).unwrap();
        let v_esc = ci_pins::check_repo(&repo);
        assert!(rules(&v_esc).contains(&"symlink-escape".to_string()), "{v_esc:?}");

        // Symlink escape on .github/workflows directory itself
        let td_dir_esc = TempDir::new("ci-pins-dir-symlink");
        let outside_dir = td_dir_esc.path().join("outside-wfs");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("ci.yml"), GOOD_WORKFLOW).unwrap();
        let repo2 = td_dir_esc.path().join("repo2");
        fs::create_dir_all(repo2.join(".github")).unwrap();
        symlink(&outside_dir, repo2.join(".github/workflows")).unwrap();
        let v_desc = ci_pins::check_repo(&repo2);
        assert!(rules(&v_desc).contains(&"symlink-escape".to_string()), "{v_desc:?}");

        // FIFO named fifo.yml fails closed without hanging (O_NONBLOCK + fstat)
        let td_fifo = TempDir::new("ci-pins-fifo");
        let fifo_wf = td_fifo.path().join(".github/workflows");
        fs::create_dir_all(&fifo_wf).unwrap();
        let fifo_path = fifo_wf.join("fifo.yml");
        let status = Command::new("mkfifo").arg(&fifo_path).status().expect("mkfifo");
        assert!(status.success());
        let v_fifo = ci_pins::check_repo(td_fifo.path());
        assert!(rules(&v_fifo).contains(&"unreadable-workflow".to_string()), "{v_fifo:?}");
    }
}

#[test]
fn ci_pins_differential_parity_against_python_live_and_synthetic() {
    let root = repo_root();
    let py_script = root.join("coo/scripts/check-ci-pins.py");
    let bin = pure_guards_bin();
    let root_s = root.to_string_lossy().into_owned();

    // 1. Live repo --check exact stdout & exit code parity
    let py_live = run_py(&py_script, &["--check", "--repo", &root_s]);
    let rs_live = run_bin(&bin, &["check-ci-pins", "--check", "--repo", &root_s]);
    assert!(py_live.status.success());
    assert!(rs_live.status.success());
    assert_eq!(
        String::from_utf8_lossy(&rs_live.stdout),
        String::from_utf8_lossy(&py_live.stdout)
    );
    assert!(String::from_utf8_lossy(&rs_live.stdout).contains("CI_PINS PASS workflows="));

    // 2. --selftest exact stdout & exit code parity
    let py_st = run_py(&py_script, &["--selftest"]);
    let rs_st = run_bin(&bin, &["check-ci-pins", "--selftest"]);
    assert!(py_st.status.success());
    assert!(rs_st.status.success());
    assert_eq!(
        String::from_utf8_lossy(&rs_st.stdout),
        String::from_utf8_lossy(&py_st.stdout)
    );

    // 3. Synthetic multi-violation repo: exact line-for-line parity + --json verification
    let td = TempDir::new("ci-pins-diff");
    let wf_dir = td.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("a.yml"),
        concat!(
            "jobs:\n",
            "  bad:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: actions/checkout@v4\n",
            "      - uses: docker://alpine:latest\n",
            "      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31\n",
            "        with:\n",
            "          toolchain: stable\n",
            "      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1\n",
            "        with:\n",
            "          python-version: \"3.x\"\n",
            "      - run: |\n",
            "          cargo test --offline --workspace\n",
            "          cargo clippy --offline --locked --workspace -- -D warnings\n",
        ),
    )
    .unwrap();
    fs::write(wf_dir.join("b.yaml"), GOOD_WORKFLOW).unwrap();

    let td_s = td.path().to_string_lossy().into_owned();
    let py_bad = run_py(&py_script, &["--check", "--repo", &td_s]);
    let rs_bad = run_bin(&bin, &["check-ci-pins", "--check", "--repo", &td_s]);
    assert_eq!(py_bad.status.code(), Some(1));
    assert_eq!(rs_bad.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&rs_bad.stdout),
        String::from_utf8_lossy(&py_bad.stdout)
    );

    // 4. Rust --json output on fail and pass
    let rs_json_fail = run_bin(&bin, &["check-ci-pins", "--check", "--repo", &td_s, "--json"]);
    assert_eq!(rs_json_fail.status.code(), Some(1));
    let j_fail = json::parse(&String::from_utf8_lossy(&rs_json_fail.stdout)).expect("valid json");
    let obj = j_fail.as_object().expect("json object");
    assert_eq!(obj.get("ok").and_then(json::JsonValue::as_bool), Some(false));
    assert_eq!(obj.get("workflows").and_then(json::JsonValue::as_u64_exact), Some(2));
    assert_eq!(obj.get("violations").and_then(json::JsonValue::as_array).map(<[json::JsonValue]>::len), Some(6));

    let rs_json_ok = run_bin(&bin, &["check-ci-pins", "--check", "--repo", &root_s, "--json"]);
    assert_eq!(rs_json_ok.status.code(), Some(0));
    let j_ok = json::parse(&String::from_utf8_lossy(&rs_json_ok.stdout)).expect("valid json");
    assert_eq!(j_ok.as_object().unwrap().get("ok").and_then(json::JsonValue::as_bool), Some(true));
    assert_eq!(
        j_ok.as_object().unwrap().get("violations").and_then(json::JsonValue::as_array).map(<[json::JsonValue]>::len),
        Some(0)
    );

    // 5. CLI help & bad arg exit codes
    assert_eq!(run_bin(&bin, &["check-ci-pins", "--help"]).status.code(), Some(0));
    assert_eq!(run_bin(&bin, &["check-ci-pins", "--bogus"]).status.code(), Some(2));
    assert_eq!(run_bin(&bin, &["check-ci-pins", "--repo"]).status.code(), Some(2));
}

// ===========================================================================
// 2. check-worktree-isolation unit, Rust-lexer, lookaround & differential tests
// ===========================================================================

type FindingTuple = (String, u64, String, String);

fn normalize_findings_json(raw: &str) -> (bool, u64, Vec<FindingTuple>) {
    let val = json::parse(raw).unwrap_or_else(|e| panic!("invalid json ({e}): {raw:?}"));
    let obj = val.as_object().expect("json object");
    let ok = obj.get("ok").and_then(json::JsonValue::as_bool).expect("ok bool");
    let scanned = obj.get("scanned").and_then(json::JsonValue::as_u64_exact).expect("scanned u64");
    let arr = obj.get("findings").and_then(json::JsonValue::as_array).expect("findings array");
    let mut hits = Vec::new();
    for item in arr {
        let fo = item.as_object().expect("finding object");
        hits.push((
            fo.get("file").and_then(json::JsonValue::as_str).unwrap().to_string(),
            fo.get("line").and_then(json::JsonValue::as_u64_exact).unwrap(),
            fo.get("rule").and_then(json::JsonValue::as_str).unwrap().to_string(),
            fo.get("fix").and_then(json::JsonValue::as_str).unwrap().to_string(),
        ));
    }
    (ok, scanned, hits)
}

#[test]
fn worktree_isolation_live_repo_differential_parity() {
    let root = repo_root();
    let py_script = root.join("coo/scripts/check-worktree-isolation.py");
    let bin = pure_guards_bin();
    let root_s = root.to_string_lossy().into_owned();

    // 1. --selftest exact parity
    let py_st = run_py(&py_script, &["--selftest"]);
    let rs_st = run_bin(&bin, &["check-worktree-isolation", "--selftest"]);
    assert!(py_st.status.success(), "py stderr={}", String::from_utf8_lossy(&py_st.stderr));
    assert!(rs_st.status.success(), "rs stderr={}", String::from_utf8_lossy(&rs_st.stderr));
    assert_eq!(
        String::from_utf8_lossy(&rs_st.stdout).trim(),
        "WORKTREE_ISOLATION_SELFTEST_OK positive=3 negative=4 mutation=1"
    );
    assert_eq!(
        String::from_utf8_lossy(&rs_st.stdout),
        String::from_utf8_lossy(&py_st.stdout)
    );

    // 2. scan --repo /home/syuan/pure --json exact parity
    let py_sc = run_py(&py_script, &["scan", "--repo", &root_s, "--json"]);
    let rs_sc = run_bin(&bin, &["check-worktree-isolation", "scan", "--repo", &root_s, "--json"]);
    assert!(py_sc.status.success());
    assert!(rs_sc.status.success());
    let py_norm = normalize_findings_json(&String::from_utf8_lossy(&py_sc.stdout));
    let rs_norm = normalize_findings_json(&String::from_utf8_lossy(&rs_sc.stdout));
    assert!(rs_norm.0, "expected ok=true");
    assert!(rs_norm.1 >= 100, "expected scanned >= 100, got {}", rs_norm.1);
    assert!(rs_norm.2.is_empty(), "expected 0 findings, got {:?}", rs_norm.2);
    assert_eq!(rs_norm, py_norm, "Rust vs Python live scan mismatch");

    // 3. scan plain output parity
    let py_plain = run_py(&py_script, &["scan", "--repo", &root_s]);
    let rs_plain = run_bin(&bin, &["check-worktree-isolation", "scan", "--repo", &root_s]);
    assert_eq!(
        String::from_utf8_lossy(&rs_plain.stdout),
        String::from_utf8_lossy(&py_plain.stdout)
    );

    // 4. detect plain & json parity
    for extra in [&[][..], &["--json"][..]] {
        let mut py_args = vec!["detect", "--repo", &root_s];
        py_args.extend_from_slice(extra);
        let mut rs_args = vec!["check-worktree-isolation", "detect", "--repo", &root_s];
        rs_args.extend_from_slice(extra);
        let py_d = run_py(&py_script, &py_args);
        let rs_d = run_bin(&bin, &rs_args);
        assert!(py_d.status.success() && rs_d.status.success());
        assert_eq!(
            String::from_utf8_lossy(&rs_d.stdout),
            String::from_utf8_lossy(&py_d.stdout)
        );
    }

    // 5. print-env shell & json parity
    for fmt in ["shell", "json"] {
        let py_e = run_py(&py_script, &["print-env", "--repo", &root_s, "--format", fmt]);
        let rs_e = run_bin(
            &bin,
            &["check-worktree-isolation", "print-env", "--repo", &root_s, "--format", fmt],
        );
        assert!(py_e.status.success() && rs_e.status.success());
        assert_eq!(
            String::from_utf8_lossy(&rs_e.stdout),
            String::from_utf8_lossy(&py_e.stdout)
        );
    }
}

#[test]
fn worktree_isolation_differential_synthetic_patterns_eol_and_lookarounds() {
    let root = repo_root();
    let py_script = root.join("coo/scripts/check-worktree-isolation.py");
    let bin = pure_guards_bin();
    let td = TempDir::new("wt-iso-diff");
    let repo = td.path().join("repo");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    // 1. All 6 LIVE_PATTERNS + lookaround boundary checks + isolation-ok opt-out
    let py_all = format!(
        "A = \"{}\"\n\
         B = Path.home() / \"{}\"\n\
         C1 = \"{}\"\n\
         C2 = \"{}\"\n\
         C3 = \"{}\"\n\
         C4 = \"{}\"\n\
         C5 = \"{} and {}\"\n\
         D1 = \"{}\"\n\
         D2 = \"{}\"\n\
         E = \"{}\"\n\
         F1 = \"http://{}\"\n\
         F2 = \"bind {}\"\n\
         F3 = \"foo{}\"\n\
         F4 = \"foo{} and {}\"\n\
         F5 = \"bare {}\"\n\
         G1 = \"{}\"\n\
         G2 = \"{}\"\n\
         H = \"{}\"  # isolation-ok\n\
         I = \"{}\"  # worktree-isolation-ok\n",
        fx_chief_discord("~/", "/inbox.jsonl"),              // line 1: live_chief_discord_dir
        fx_chief_discord("", ""),                            // line 2: live_chief_discord_dir
        fx_chief_dir("~/", "/tasks.jsonl"),                  // line 3: live_chief_dir
        fx_chief_dir("~/", "/discord"),                      // line 4: negative lookahead (/discord)
        fx_chief_dir("~/", "2/tasks.jsonl"),                 // line 5: negative lookahead (\w)
        fx_chief_dir("~/", "-other"),                        // line 6: live_chief_dir
        fx_chief_discord("~/", ""),                          // line 7: BOTH chief-discord AND chief/db
        fx_chief_dir("~/", "/db"),
        fx_pure_state("$HOME/", "pure"),                     // line 8: live_pure_state_dir
        fx_pure_state("/home/alice/", "tmux-ai"),            // line 9: live_pure_state_dir
        fx_pure_cfg("~/", "/waivers.json"),                  // line 10: live_pure_config_dir
        fx_host_port("0.0.0.0", "8447"),                     // line 11: live_prod_port
        fx_bare_port("36591"),                               // line 12: live_prod_port (bare)
        fx_bare_port("36591"),                               // line 13: negative lookbehind (\w before :)
        fx_bare_port("36591"),                               // line 14: lookbehind reject + bare accept
        fx_bare_port("8446"),
        fx_bare_port("8445"),                                // line 15: bare :8445 not matched
        fx_webhook("discord.com", "12345", "abc"),           // line 16: live_discord_webhook
        fx_webhook("discordapp.com", "99999", "xyz"),        // line 17: live_discord_webhook
        fx_pure_cfg("~/", "/skip1.json"),                    // line 18: suppressed
        fx_host_port("localhost", "8445"),                   // line 19: suppressed
    );
    fs::write(repo.join("tests/test_patterns.py"), py_all).unwrap();

    // 2. Shell test file
    let sh_test = format!(
        "#!/bin/sh\n\
         curl -s http://{}/healthz\n\
         echo safe\n",
        fx_host_port("127.0.0.1", "8428")
    );
    fs::write(repo.join("tests/test_shell.sh"), sh_test).unwrap();

    // 3. CR-only .rs file with inline #[cfg(test)]
    let cr_only = format!(
        "const PROD: &str = \"http://{}/prod\";\r\
         #[cfg(test)]\r\
         mod tests {{\r\
             const BAD: &str = \"{}\";\r\
         }}\r",
        fx_host_port("localhost", "8445"),
        fx_chief_discord("~/", "/inbox.jsonl")
    );
    fs::write(repo.join("src/cr_only.rs"), cr_only.as_bytes()).unwrap();

    // 4. LF .rs file with \x0c, \x0b, \u{0085}, \u{2028}, \u{2029}, and bare \r before #[cfg(test)]
    let ff_cr = format!(
        "const A: &str = \"before\x0cafter\u{0085}nel\";\n\
         const B: &str = \"bare\rcr\x0bvt\u{2028}ls\u{2029}ps\";\n\
         #[cfg(test)]\n\
         mod tests {{\n\
             const BAD: &str = \"{}\";\n\
         }}\n",
        fx_chief_discord("~/", "/inbox.jsonl")
    );
    fs::write(repo.join("src/ff_cr.rs"), ff_cr.as_bytes()).unwrap();

    // 5. Standalone #[tokio::test] and #[cfg(all(test, unix))] + raw string + block comment
    let rs_inline = format!(
        "const PROD: &str = \"http://{}/ok\";\n\
         /* outer block comment */\n\
         #[tokio::test]\n\
         async fn hits_webhook() {{\n\
             let _raw = r#\"safe {{ braces }}\"#;\n\
             let _url = \"{}\";\n\
         }}\n\
         fn prod_after() {{\n\
             let _ok = \"http://{}/prod\";\n\
         }}\n",
        fx_host_port("localhost", "8445"),
        fx_webhook("discord.com", "42", "tok"),
        fx_host_port("localhost", "8445")
    );
    fs::write(repo.join("src/inline_tokio.rs"), rs_inline).unwrap();

    // 6. Clean prod-only .rs file (must NOT be discovered)
    fs::write(
        repo.join("src/prod_only.rs"),
        format!("const URL: &str = \"http://{}/prod\";\n", fx_host_port("localhost", "8445")),
    )
    .unwrap();

    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-qm", "seed"]);

    let repo_s = repo.to_string_lossy().into_owned();
    let py_res = run_py(&py_script, &["scan", "--repo", &repo_s, "--json"]);
    let rs_res = run_bin(&bin, &["check-worktree-isolation", "scan", "--repo", &repo_s, "--json"]);
    assert_eq!(py_res.status.code(), Some(1));
    assert_eq!(rs_res.status.code(), Some(1));

    let py_norm = normalize_findings_json(&String::from_utf8_lossy(&py_res.stdout));
    let rs_norm = normalize_findings_json(&String::from_utf8_lossy(&rs_res.stdout));
    assert_eq!(rs_norm, py_norm, "differential scan mismatch:\nrs={rs_norm:?}\npy={py_norm:?}");
    assert_eq!(rs_norm.1, 5, "expected 5 discovered test/inline-test files");

    // Verify exact CR-only line 4 and \x0c/bare-\r line 5
    let hit_keys: BTreeSet<(String, u64, String)> = rs_norm
        .2
        .iter()
        .map(|(f, l, r, _)| (f.clone(), *l, r.clone()))
        .collect();
    assert!(hit_keys.contains(&("src/cr_only.rs".to_string(), 4, "live_chief_discord_dir".to_string())));
    assert!(hit_keys.contains(&("src/ff_cr.rs".to_string(), 5, "live_chief_discord_dir".to_string())));
    assert!(hit_keys.contains(&("src/inline_tokio.rs".to_string(), 6, "live_discord_webhook".to_string())));
    assert!(hit_keys.contains(&("tests/test_shell.sh".to_string(), 2, "live_prod_port".to_string())));
    // Ensure line 4 (/discord), line 5 (chief2), line 13 (foo:36591), line 15 (bare :8445),
    // line 18 (isolation-ok), line 19 (worktree-isolation-ok) were NOT flagged.
    for clean_line in [4u64, 5, 13, 15, 18, 19] {
        assert!(
            !rs_norm.2.iter().any(|(f, l, _, _)| f == "tests/test_patterns.py" && *l == clean_line),
            "unexpected hit on tests/test_patterns.py:{clean_line}: {:?}",
            rs_norm.2
        );
    }

    // Explicit --paths differential parity
    let sh_path = repo.join("tests/test_shell.sh").to_string_lossy().into_owned();
    let py_p = run_py(&py_script, &["scan", "--repo", &repo_s, "--paths", &sh_path, "--json"]);
    let rs_p = run_bin(
        &bin,
        &["check-worktree-isolation", "scan", "--repo", &repo_s, "--paths", &sh_path, "--json"],
    );
    assert_eq!(
        normalize_findings_json(&String::from_utf8_lossy(&rs_p.stdout)),
        normalize_findings_json(&String::from_utf8_lossy(&py_p.stdout))
    );
}

#[test]
fn worktree_isolation_rust_lexer_nested_comments_raw_strings_chars_lifetimes() {
    let td = TempDir::new("wt-iso-rust-lex");
    let rs_file = td.path().join("tricky.rs");
    let bad_dir = fx_chief_discord("~/", "/inbox.jsonl");
    let src = format!(
        "fn prod_with_lifetime<'a>(x: &'a str) -> char {{\n\
             let _c = '}}';\n\
             let _b = b'}}';\n\
             let _u = '\\u{{7d}}';\n\
             let _r = r#\"\n\
         #[cfg(test)]\n\
         mod fake_inside_raw_str {{\n\
             const IGNORE: &str = \"{bad_dir}\";\n\
         }}\n\
         \"#;\n\
             let _c_ignored = 'x';\n\
             x.chars().next().unwrap_or(_c_ignored)\n\
         }}\n\
         #[cfg(test)]\n\
         mod tests {{\n\
             /* outer /* nested */ }} */\n\
             const RAW_TRICKY: &str = r##\"\"# }} \"##;\n\
             const BYTE_STR: &[u8] = b\"}}\";\n\
             const CHAR_BRACE: char = '}}';\n\
             const MULTI_RAW: &str = r#\"\n\
             }}\n\
             \"#;\n\
             const REAL_BAD: &str = \"{bad_dir}\";\n\
         }}\n\
         fn prod_tail() {{\n\
             const STILL_PROD: &str = \"{bad_dir}\";\n\
         }}\n"
    );
    fs::write(&rs_file, &src).unwrap();

    let hits: Vec<Finding> = worktree_isolation::scan_files(
        std::slice::from_ref(&rs_file),
        td.path(),
        None,
    );
    assert_eq!(hits.len(), 1, "expected only REAL_BAD inside mod tests, got: {hits:?}");
    assert_eq!(hits[0].file, "tricky.rs");
    assert_eq!(hits[0].line, 23);
    assert_eq!(hits[0].rule, "live_chief_discord_dir");
}

#[test]
fn worktree_isolation_linked_worktree_detect_and_non_git_fail_closed() {
    let root = repo_root();
    let py_script = root.join("coo/scripts/check-worktree-isolation.py");
    let bin = pure_guards_bin();

    // 1. Non-git directory fails closed with exit 2 and stderr detail (never PASS scanned=0)
    let non_git = TempDir::new("wt-iso-nongit");
    let ng_s = non_git.path().to_string_lossy().into_owned();
    let rs_ng = run_bin(&bin, &["check-worktree-isolation", "scan", "--repo", &ng_s]);
    assert_eq!(rs_ng.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&rs_ng.stdout).contains("PASS scanned=0"));
    assert!(!String::from_utf8_lossy(&rs_ng.stderr).trim().is_empty());

    // 2. Linked worktree detect & print-env parity against Python
    let td = TempDir::new("wt-iso-linked");
    let main_repo = td.path().join("main");
    let wt = td.path().join("wt-linked");
    init_git_repo(&main_repo);
    fs::write(main_repo.join("README.md"), "# demo\n").unwrap();
    git_ok(&main_repo, &["add", "README.md"]);
    git_ok(&main_repo, &["commit", "-qm", "init"]);
    git_ok(
        &main_repo,
        &["worktree", "add", "-q", "-b", "wt-branch", &wt.to_string_lossy()],
    );

    let wt_s = wt.to_string_lossy().into_owned();
    let py_det = run_py(&py_script, &["detect", "--repo", &wt_s, "--json"]);
    let rs_det = run_bin(&bin, &["check-worktree-isolation", "detect", "--repo", &wt_s, "--json"]);
    assert!(py_det.status.success() && rs_det.status.success());
    assert_eq!(
        String::from_utf8_lossy(&rs_det.stdout),
        String::from_utf8_lossy(&py_det.stdout)
    );
    assert!(String::from_utf8_lossy(&rs_det.stdout).contains("\"linked_worktree\": true"));

    let py_env = run_py(&py_script, &["print-env", "--repo", &wt_s, "--format", "json"]);
    let rs_env = run_bin(
        &bin,
        &["check-worktree-isolation", "print-env", "--repo", &wt_s, "--format", "json"],
    );
    assert_eq!(
        String::from_utf8_lossy(&rs_env.stdout),
        String::from_utf8_lossy(&py_env.stdout)
    );

    // 3. CLI help & invalid arg handling
    assert_eq!(run_bin(&bin, &["check-worktree-isolation", "--help"]).status.code(), Some(0));
    assert_eq!(run_bin(&bin, &["check-worktree-isolation", "bogus"]).status.code(), Some(2));
    assert_eq!(
        run_bin(&bin, &["check-worktree-isolation", "print-env", "--format", "xml"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn pure_guards_multicall_argv0_and_global_selftest() {
    let bin = pure_guards_bin();
    let root = repo_root();
    let root_s = root.to_string_lossy().into_owned();

    // Global `pure-guards --selftest` exercises all guards incl. ci-pins and worktree-isolation.
    // Pass PURE_REPO explicitly so the test stays hermetic when invoked from coo/rust without ~/pure.
    let st = Command::new(&bin)
        .arg("--selftest")
        .env("PURE_REPO", &root)
        .output()
        .expect("spawn pure-guards --selftest");
    assert!(
        st.status.success(),
        "pure-guards --selftest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&st.stdout),
        String::from_utf8_lossy(&st.stderr)
    );
    let out = String::from_utf8_lossy(&st.stdout);
    assert!(out.contains("CI_PINS_SELFTEST PASS cases=8"), "{out}");
    assert!(
        out.contains("WORKTREE_ISOLATION_SELFTEST_OK positive=3 negative=4 mutation=1"),
        "{out}"
    );
    assert!(out.contains("PURE_GUARDS_SELFTEST_OK"), "{out}");

    // argv[0] multi-call symlink dispatch
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let td = TempDir::new("pure-guards-argv0");
        let link_ci = td.path().join("check-ci-pins");
        let link_wt = td.path().join("check-worktree-isolation");
        symlink(&bin, &link_ci).unwrap();
        symlink(&bin, &link_wt).unwrap();

        let r_ci = run_bin(&link_ci, &["--check", "--repo", &root_s]);
        assert!(r_ci.status.success());
        assert!(String::from_utf8_lossy(&r_ci.stdout).contains("CI_PINS PASS workflows="));

        let r_wt = run_bin(&link_wt, &["scan", "--repo", &root_s, "--json"]);
        assert!(r_wt.status.success());
        let (ok, scanned, findings) = normalize_findings_json(&String::from_utf8_lossy(&r_wt.stdout));
        assert!(ok && scanned >= 100 && findings.is_empty());
    }
}

#[test]
fn worktree_isolation_linear_time_stress_and_malformed_cfg_edges() {
    let root = repo_root();
    let py_script = root.join("coo/scripts/check-worktree-isolation.py");
    let bin = pure_guards_bin();
    let td = TempDir::new("wt-iso-linear");
    let p36591 = fx_bare_port("36591");

    // 1. P1 stress #1: 5,000 unclosed `#[cfg(a\n` followed by `mytest)\n]` (must be O(N), < 100ms debug)
    let f_cfg_stress = td.path().join("cfg_stress.rs");
    let cfg_stress_src = format!(
        "{}mytest)\n]\nconst X: &str = \"{p36591}\";\n",
        "#[cfg(a\n".repeat(5_000)
    );
    fs::write(&f_cfg_stress, &cfg_stress_src).unwrap();
    let t0 = Instant::now();
    let hits_cfg_none = worktree_isolation::scan_files(
        std::slice::from_ref(&f_cfg_stress),
        td.path(),
        None,
    );
    let dt_cfg_none = t0.elapsed();
    assert!(hits_cfg_none.is_empty(), "expected 0 hits, got: {hits_cfg_none:?}");
    assert!(
        dt_cfg_none.as_millis() < 100,
        "P1 cfg_stress exceeded 100ms: {:?}",
        dt_cfg_none
    );

    // Also verify resumption right after `failed_cfg_until` catches a real `#[cfg(test)]` block.
    let f_cfg_resume = td.path().join("cfg_resume.rs");
    let cfg_resume_src = format!(
        "{}mytest)]\n#[cfg(test)]\nmod t {{ const X: &str = \"{p36591}\"; }}\n",
        "#[cfg(a\n".repeat(5_000)
    );
    fs::write(&f_cfg_resume, &cfg_resume_src).unwrap();
    let t1 = Instant::now();
    let hits_cfg_resume = worktree_isolation::scan_files(
        std::slice::from_ref(&f_cfg_resume),
        td.path(),
        None,
    );
    let dt_cfg_resume = t1.elapsed();
    assert_eq!(hits_cfg_resume.len(), 1, "got: {hits_cfg_resume:?}");
    assert_eq!(hits_cfg_resume[0].line, 5_003);
    assert_eq!(hits_cfg_resume[0].rule, "live_prod_port");
    assert!(
        dt_cfg_resume.as_millis() < 100,
        "P1 cfg_resume exceeded 100ms: {:?}",
        dt_cfg_resume
    );

    // 2. P1 stress #2: 50,000 `#[` on one line + test + bare prod port (must be O(N), < 100ms debug)
    let f_attr_flood = td.path().join("attr_flood.rs");
    let attr_flood_src = format!("{}test {p36591}", "#[".repeat(50_000));
    fs::write(&f_attr_flood, &attr_flood_src).unwrap();
    let t2 = Instant::now();
    let hits_flood = worktree_isolation::scan_files(
        std::slice::from_ref(&f_attr_flood),
        td.path(),
        None,
    );
    let dt_flood = t2.elapsed();
    assert!(hits_flood.is_empty(), "expected 0 hits, got: {hits_flood:?}");
    assert!(
        dt_flood.as_millis() < 100,
        "P1 attr_flood exceeded 100ms: {:?}",
        dt_flood
    );

    // 3. P1 edge cases: malformed `#[cfg(a` before real `#[cfg(test)]` or `#[test]` + Python parity
    let edge_repo = td.path().join("edge-repo");
    init_git_repo(&edge_repo);
    fs::create_dir_all(edge_repo.join("src")).unwrap();
    let edge_a = edge_repo.join("src/edge_nonws_cfg.rs");
    fs::write(
        &edge_a,
        format!("let x = #[cfg(a\n#[cfg(test)]\nconst X: &str = \"{p36591}\";\n"),
    )
    .unwrap();
    let edge_b = edge_repo.join("src/edge_ws_cfg.rs");
    fs::write(
        &edge_b,
        format!("#[cfg(a\n#[cfg(test)]\nconst X: &str = \"{p36591}\";\n"),
    )
    .unwrap();
    let edge_c = edge_repo.join("src/edge_cfg_then_test.rs");
    fs::write(
        &edge_c,
        format!("#[cfg(a\n#[test]\nfn t() {{ const X: &str = \"{p36591}\"; }}\n]\n"),
    )
    .unwrap();
    git_ok(&edge_repo, &["add", "-A"]);
    git_ok(&edge_repo, &["commit", "-qm", "edges"]);

    let edge_s = edge_repo.to_string_lossy().into_owned();
    let py_edge = run_py(&py_script, &["scan", "--repo", &edge_s, "--json"]);
    let rs_edge = run_bin(
        &bin,
        &["check-worktree-isolation", "scan", "--repo", &edge_s, "--json"],
    );
    assert_eq!(py_edge.status.code(), Some(1));
    assert_eq!(rs_edge.status.code(), Some(1));
    let py_norm = normalize_findings_json(&String::from_utf8_lossy(&py_edge.stdout));
    let rs_norm = normalize_findings_json(&String::from_utf8_lossy(&rs_edge.stdout));
    assert_eq!(rs_norm, py_norm, "malformed cfg edge parity mismatch");
    assert_eq!(rs_norm.2.len(), 3);
    for (_, line, rule, _) in &rs_norm.2 {
        assert_eq!(*line, 3);
        assert_eq!(rule, "live_prod_port");
    }

    // 4. P2 stress: single-line `.js` test file with bare prod port repeated 50,000 times (< 100ms debug, 1 hit)
    let js_dir = td.path().join("tests");
    fs::create_dir_all(&js_dir).unwrap();
    let f_js_hit = js_dir.join("stress.test.js");
    fs::write(&f_js_hit, format!("{p36591} ").repeat(50_000)).unwrap();
    let t3 = Instant::now();
    let hits_js = worktree_isolation::scan_files(
        std::slice::from_ref(&f_js_hit),
        td.path(),
        None,
    );
    let dt_js = t3.elapsed();
    assert_eq!(hits_js.len(), 1, "expected 1 hit on line 1, got: {hits_js:?}");
    assert_eq!(hits_js[0].line, 1);
    assert_eq!(hits_js[0].rule, "live_prod_port");
    assert!(
        dt_js.as_millis() < 100,
        "P2 js_hit stress exceeded 100ms: {:?}",
        dt_js
    );

    // Also verify negative-lookbehind flood (`foo` + bare prod port) x 50,000 stays O(N) (< 100ms debug, 0 hits)
    let f_js_neg = js_dir.join("stress_neg.test.js");
    fs::write(&f_js_neg, format!("foo{p36591} ").repeat(50_000)).unwrap();
    let t4 = Instant::now();
    let hits_js_neg = worktree_isolation::scan_files(
        std::slice::from_ref(&f_js_neg),
        td.path(),
        None,
    );
    let dt_js_neg = t4.elapsed();
    assert!(hits_js_neg.is_empty(), "expected 0 hits, got: {hits_js_neg:?}");
    assert!(
        dt_js_neg.as_millis() < 100,
        "P2 js_neg stress exceeded 100ms: {:?}",
        dt_js_neg
    );
}

#[test]
fn new_rust_files_self_scan_zero_findings() {
    let root = repo_root();
    let files = vec![
        root.join("coo/rust/pure-guards/src/ci_pins.rs"),
        root.join("coo/rust/pure-guards/src/worktree_isolation.rs"),
        root.join("coo/rust/pure-guards/tests/ci_pins_and_worktree_isolation.rs"),
    ];
    let hits = worktree_isolation::scan_files(&files, &root, None);
    assert_eq!(hits, Vec::new(), "new Rust files must stay clean under worktree-isolation scan");
}
