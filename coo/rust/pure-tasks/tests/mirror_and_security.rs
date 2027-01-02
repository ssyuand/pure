//! Integration tests for `pure-tasks mirror` (redaction, post-scan, SHA-256 skip, git containment)
//! and W2B filesystem/symlink/FIFO/permission hardening.

use pure_common::json::parse_strict;
use pure_tasks::storage::create_canonical_temp_dir;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pure-tasks")
}

fn run_cli_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).env("NO_COLOR", "1");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn pure-tasks")
}

fn run_cli(args: &[&str]) -> Output {
    run_cli_env(args, &[])
}

fn stdout_str(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).expect("utf8 stdout")
}

fn stderr_str(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).expect("utf8 stderr")
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.name", "Test Bot"],
        vec!["config", "user.email", "test@example.invalid"],
    ] {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(&args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git setup failed: {:?}", out);
    }
}

fn git_commit_count(repo: &Path) -> usize {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-list", "--count", "HEAD"])
        .output()
        .unwrap();
    if !out.status.success() {
        return 0;
    }
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap_or(0)
}

#[test]
fn mirror_deep_redaction_home_post_scan_and_sha256_idempotency() {
    let root = create_canonical_temp_dir("pt-mirror-red").unwrap();
    let fake_home = root.join("fakehome");
    fs::create_dir_all(&fake_home).unwrap();
    let ledger = root.join("tasks.jsonl");
    let dst = root.join("nested").join("mirror.jsonl");

    let pem_begin = ["-----", "BEGIN ", "PRIVATE ", "KEY-----"].concat();
    let pem_end = ["-----", "END ", "PRIVATE ", "KEY-----"].concat();
    let pem_body = "MIIEvgIBADANBgkqhkiG9w0B";
    let pem_pkcs8 = format!("{pem_begin}\\n{pem_body}\\n{pem_end}");

    let tok_gh = ["ghp", "_", "AbCdEfGhIjKlMnOpQrStUvWx"].concat();
    let tok_ai = ["AI", "za", "SyDummyKey0123456789ABCDEF"].concat();
    let auth_basic = format!("Authorization: {} {}", "Basic", "dXNlcjpzdXBlcnNlY3JldA==");
    let auth_digest = "Authorization: Digest username=\\\"u\\\", response=\\\"deadbeef123456\\\"";
    let auth_bearer = format!("Authorization: {} {}", "Bearer", "eyJhbGciOiJIUzI1NiJ9.abcdef");
    let cookie_hdr = "Cookie: sid=abc123; csrf=xyz789; pref=dark";
    let set_cookie_hdr = "Set-Cookie: sess=secret999; Path=/; HttpOnly";
    let api_kv = "api-key=mySecretApiKey123";
    let ptb_hook = ["https://ptb.discordapp.com", "api", "webhooks", "111", "PtbSecret_1"].join("/");
    let priv1 = ["10", "0", "0", "1"].join(".");
    let priv2 = ["100", "64", "0", "1"].join(".");
    let pub_ip = "8.8.8.8";
    let fh = fake_home.to_str().unwrap();

    let line = format!(
        "{{\"op\":\"add\",\"id\":\"t-sec\",\"title\":\"{pem_pkcs8}\",\"status\":\"backlog\",\"repo\":\"r1\",\"why\":\"{auth_basic}\\n{auth_digest}\\n{auth_bearer}\\n{cookie_hdr}\\n{set_cookie_hdr}\\n{api_kv}\",\"note\":\"{tok_gh} {tok_ai} {ptb_hook} priv={priv1},{priv2} pub={pub_ip} path={fh}/.local/share/demo sibling={fh}2/keep.txt\",\"meta\":{{\"nested\":[\"host={priv1}\",\"home={fh}/work\"]}},\"ts\":\"2026-12-30T00:00:00Z\"}}\n"
    );
    fs::write(&ledger, line.as_bytes()).unwrap();

    // --check-only before write -> rc=1, does not create parent dir
    let r_chk0 = run_cli_env(
        &[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            dst.to_str().unwrap(),
            "--redact-home",
            "--check-only",
        ],
        &[("HOME", fh)],
    );
    assert_eq!(r_chk0.status.code(), Some(1), "{}", stdout_str(&r_chk0));
    assert!(!dst.exists());
    assert!(!dst.parent().unwrap().exists());

    // First write -> rc=0, changed=true, mode 0600, all secrets/IPs/home redacted
    let r1 = run_cli_env(
        &[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            dst.to_str().unwrap(),
            "--redact-home",
        ],
        &[("HOME", fh)],
    );
    assert_eq!(r1.status.code(), Some(0), "{}", stderr_str(&r1));
    assert!(stdout_str(&r1).contains("MIRROR_OK changed=true lines=1"));

    let out_text = fs::read_to_string(&dst).unwrap();
    for leak in [
        pem_body,
        "AbCdEfGhIjKlMnOpQrStUvWx",
        "SyDummyKey0123456789ABCDEF",
        "dXNlcjpzdXBlcnNlY3JldA==",
        "deadbeef123456",
        "eyJhbGciOiJIUzI1NiJ9.abcdef",
        "abc123",
        "xyz789",
        "secret999",
        "mySecretApiKey123",
        "PtbSecret_1",
        &priv1,
        &priv2,
    ] {
        assert!(!out_text.contains(leak), "mirror leaked {leak}:\n{out_text}");
    }
    assert!(out_text.contains("[REDACTED:PRIVATE_KEY]"));
    assert!(out_text.contains("[REDACTED_IP]"));
    assert!(out_text.contains(pub_ip));
    assert!(out_text.contains("path=~/.local/share/demo"));
    assert!(out_text.contains("home=~/work"));
    assert!(out_text.contains(&format!("sibling={fh}2/keep.txt")));

    #[cfg(unix)]
    {
        let st1 = fs::metadata(&dst).unwrap();
        assert_eq!(st1.permissions().mode() & 0o777, 0o600);

        // Second mirror skips rewrite completely (same inode & mtime)
        let r2 = run_cli_env(
            &[
                "mirror",
                "--ledger",
                ledger.to_str().unwrap(),
                "--dst",
                dst.to_str().unwrap(),
                "--redact-home",
            ],
            &[("HOME", fh)],
        );
        assert_eq!(r2.status.code(), Some(0));
        assert!(stdout_str(&r2).contains("changed=false"));
        let st2 = fs::metadata(&dst).unwrap();
        assert_eq!(st1.ino(), st2.ino());
        assert_eq!(st1.mtime_nsec(), st2.mtime_nsec());
    }

    // Post-scan abort on truncated dangling PEM header AND dict-key IP leak
    let sentinel = fs::read(&dst).unwrap();
    let bad_pem = root.join("bad-pem.jsonl");
    fs::write(
        &bad_pem,
        format!("{{\"op\":\"add\",\"id\":\"t-p\",\"title\":\"dangling {pem_begin} MIIE\",\"status\":\"backlog\",\"ts\":\"2026-12-30T00:00:00Z\"}}\n"),
    ).unwrap();
    let r_pem = run_cli(&["mirror", "--ledger", bad_pem.to_str().unwrap(), "--dst", dst.to_str().unwrap()]);
    assert_eq!(r_pem.status.code(), Some(2));
    assert_eq!(fs::read(&dst).unwrap(), sentinel);

    let key_leak_led = root.join("key-leak.jsonl");
    let leak_ip = ["10", "20", "30", "40"].join(".");
    fs::write(
        &key_leak_led,
        format!("{{\"op\":\"add\",\"id\":\"t-k\",\"title\":\"ok\",\"status\":\"backlog\",\"meta\":{{\"{leak_ip}\":\"v\"}},\"ts\":\"2026-12-30T00:00:00Z\"}}\n"),
    ).unwrap();
    let r_kl = run_cli(&["mirror", "--ledger", key_leak_led.to_str().unwrap(), "--dst", dst.to_str().unwrap()]);
    assert_eq!(r_kl.status.code(), Some(2));
    assert_eq!(fs::read(&dst).unwrap(), sentinel);

    // U+2028 / U+2029 preservation
    let u_led = root.join("u2028.jsonl");
    let u_dst = root.join("u2028-mirror.jsonl");
    fs::write(
        &u_led,
        "{\"op\":\"add\",\"id\":\"t-u\",\"title\":\"a\u{2028}b\u{2029}c\",\"status\":\"backlog\",\"ts\":\"2026-12-30T00:00:00Z\"}\n",
    ).unwrap();
    let r_u = run_cli(&["mirror", "--ledger", u_led.to_str().unwrap(), "--dst", u_dst.to_str().unwrap()]);
    assert_eq!(r_u.status.code(), Some(0), "{}", stderr_str(&r_u));
    let u_parsed = parse_strict(fs::read_to_string(&u_dst).unwrap().trim()).unwrap();
    assert_eq!(u_parsed.as_object().unwrap()["title"].as_str(), Some("a\u{2028}b\u{2029}c"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mirror_git_commit_and_containment_guards() {
    let root = create_canonical_temp_dir("pt-mirror-git").unwrap();
    let ledger = root.join("tasks.jsonl");
    fs::write(
        &ledger,
        "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"Mirror v1\",\"status\":\"backlog\",\"ts\":\"2026-12-30T00:00:00Z\"}\n",
    ).unwrap();
    let repo = root.join("repo");
    init_git_repo(&repo);

    // Mutually exclusive --check-only --commit -> rc=2
    assert_eq!(
        run_cli(&[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            repo.join("tasks.jsonl").to_str().unwrap(),
            "--check-only",
            "--commit",
        ]).status.code(),
        Some(2)
    );

    // First --commit creates exactly 1 commit
    let dst = repo.join("snapshots").join("tasks.jsonl");
    let r1 = run_cli(&[
        "mirror",
        "--ledger",
        ledger.to_str().unwrap(),
        "--dst",
        dst.to_str().unwrap(),
        "--commit",
    ]);
    assert_eq!(r1.status.code(), Some(0), "{}", stderr_str(&r1));
    assert!(stdout_str(&r1).contains("committed=true"));
    assert_eq!(git_commit_count(&repo), 1);

    // Repeat with no change -> 0 new commits
    let r2 = run_cli(&[
        "mirror",
        "--ledger",
        ledger.to_str().unwrap(),
        "--dst",
        dst.to_str().unwrap(),
        "--commit",
    ]);
    assert_eq!(r2.status.code(), Some(0));
    assert!(stdout_str(&r2).contains("changed=false"));
    assert!(stdout_str(&r2).contains("committed=false"));
    assert_eq!(git_commit_count(&repo), 1);

    // Drift working tree only -> restores HEAD cleanly with committed=false
    fs::write(&dst, b"{\"drifted\":true}\n").unwrap();
    let r3 = run_cli(&[
        "mirror",
        "--ledger",
        ledger.to_str().unwrap(),
        "--dst",
        dst.to_str().unwrap(),
        "--commit",
    ]);
    assert_eq!(r3.status.code(), Some(0), "{}", stderr_str(&r3));
    assert!(stdout_str(&r3).contains("changed=true"));
    assert!(stdout_str(&r3).contains("committed=false"));
    assert_eq!(git_commit_count(&repo), 1);

    // Rejects `..` escape, `.git` target, symlink escape, and non-git dir
    let esc_dotdot = repo.join("..").join("outside.jsonl");
    assert_eq!(
        run_cli(&[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            esc_dotdot.to_str().unwrap(),
            "--repo-dir",
            repo.to_str().unwrap(),
            "--commit",
        ]).status.code(),
        Some(2)
    );
    assert!(!root.join("outside.jsonl").exists());

    assert_eq!(
        run_cli(&[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            repo.join(".git").join("tasks.jsonl").to_str().unwrap(),
            "--commit",
        ]).status.code(),
        Some(2)
    );

    #[cfg(unix)]
    {
        let ext = root.join("ext");
        fs::create_dir_all(&ext).unwrap();
        symlink(&ext, repo.join("linkdir")).unwrap();
        assert_eq!(
            run_cli(&[
                "mirror",
                "--ledger",
                ledger.to_str().unwrap(),
                "--dst",
                repo.join("linkdir").join("tasks.jsonl").to_str().unwrap(),
                "--repo-dir",
                repo.to_str().unwrap(),
                "--commit",
            ]).status.code(),
            Some(2)
        );
        assert!(!ext.join("tasks.jsonl").exists());
    }

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn w2b_symlink_ancestor_ok_while_symlink_leaf_and_fifo_rejected() {
    let root = create_canonical_temp_dir("pt-w2b").unwrap();

    // 1. Symlinked ancestor directory ABOVE ledger succeeds (macOS /var -> private/var!)
    let real_parent = root.join("real_var").join("work");
    fs::create_dir_all(&real_parent).unwrap();
    let sym_var = root.join("sym_var");
    symlink(root.join("real_var"), &sym_var).unwrap();
    let ledger_under_sym_ancestor = sym_var.join("work").join("tasks.jsonl");
    let r_anc = run_cli(&[
        "add",
        "--ledger",
        ledger_under_sym_ancestor.to_str().unwrap(),
        "--id",
        "anc-1",
        "--title",
        "Under symlinked ancestor",
        "--status",
        "backlog",
    ]);
    assert_eq!(r_anc.status.code(), Some(0), "{}", stderr_str(&r_anc));
    assert_eq!(
        fs::metadata(&ledger_under_sym_ancestor).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(sym_var.join("work").join("tasks.jsonl.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 2. Symlink LEAF rejected fail-closed without creating .lock
    let decoy = root.join("decoy.jsonl");
    fs::write(&decoy, "").unwrap();
    let sym_leaf = root.join("sym-leaf.jsonl");
    symlink(&decoy, &sym_leaf).unwrap();
    assert_eq!(
        run_cli(&[
            "add",
            "--ledger",
            sym_leaf.to_str().unwrap(),
            "--id",
            "bad",
            "--title",
            "Nope",
            "--status",
            "backlog",
        ]).status.code(),
        Some(2)
    );
    assert!(!root.join("sym-leaf.jsonl.lock").exists());

    // 3. FIFO leaf rejected without blocking on check, add, or mirror
    let fifo = root.join("pipe.jsonl");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert_eq!(run_cli(&["check", "--ledger", fifo.to_str().unwrap()]).status.code(), Some(2));
    assert_eq!(
        run_cli(&["add", "--ledger", fifo.to_str().unwrap(), "--id", "f", "--title", "F", "--status", "backlog"]).status.code(),
        Some(2)
    );
    assert!(!root.join("pipe.jsonl.lock").exists());

    // 4. Mirror rejects symlink parent dir without creating nested dir
    let sym_parent = root.join("sym-parent");
    symlink(&real_parent, &sym_parent).unwrap();
    assert_eq!(
        run_cli(&[
            "mirror",
            "--ledger",
            ledger_under_sym_ancestor.to_str().unwrap(),
            "--dst",
            sym_parent.join("new_sub").join("m.jsonl").to_str().unwrap(),
        ]).status.code(),
        Some(2)
    );
    assert!(!real_parent.join("new_sub").exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_fixes_relative_mirror_commit_and_symlink_dir_ledger_and_dispatcher() {
    let root = create_canonical_temp_dir("pt-rel-sym").unwrap();
    let ledger = root.join("src-tasks.jsonl");
    assert_eq!(
        run_cli(&[
            "add",
            "--ledger",
            ledger.to_str().unwrap(),
            "--id",
            "rel-1",
            "--title",
            "Relative mirror test",
            "--status",
            "backlog",
            "--repo",
            "pure",
        ])
        .status
        .code(),
        Some(0)
    );

    // P1-2: Relative `--dst tasks.jsonl --commit`, `./tasks.jsonl --commit`, and `new_sub/tasks.jsonl --commit`
    let repo = root.join("rel-repo");
    fs::create_dir_all(&repo).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
    }

    let r_rel1 = Command::new(env!("CARGO_BIN_EXE_pure-tasks"))
        .current_dir(&repo)
        .args([
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            "tasks.jsonl",
            "--commit",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r_rel1.status.code(), Some(0), "{}", stderr_str(&r_rel1));
    let j1 = parse_strict(&stdout_str(&r_rel1)).unwrap();
    assert_eq!(j1.as_object().unwrap()["committed"].as_bool(), Some(true));
    assert!(repo.join("tasks.jsonl").is_file());

    // Mutate ledger and re-mirror with `./tasks.jsonl`
    assert_eq!(
        run_cli(&[
            "add",
            "--ledger",
            ledger.to_str().unwrap(),
            "--id",
            "rel-2",
            "--title",
            "Second entry",
            "--status",
            "backlog",
            "--repo",
            "pure",
        ])
        .status
        .code(),
        Some(0)
    );
    let r_rel2 = Command::new(env!("CARGO_BIN_EXE_pure-tasks"))
        .current_dir(&repo)
        .args([
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            "./tasks.jsonl",
            "--commit",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r_rel2.status.code(), Some(0), "{}", stderr_str(&r_rel2));
    let j2 = parse_strict(&stdout_str(&r_rel2)).unwrap();
    assert_eq!(j2.as_object().unwrap()["committed"].as_bool(), Some(true));

    // Relative nested subdir `new_sub/tasks.jsonl`
    let r_rel3 = Command::new(env!("CARGO_BIN_EXE_pure-tasks"))
        .current_dir(&repo)
        .args([
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            "new_sub/tasks.jsonl",
            "--commit",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r_rel3.status.code(), Some(0), "{}", stderr_str(&r_rel3));
    let j3 = parse_strict(&stdout_str(&r_rel3)).unwrap();
    assert_eq!(j3.as_object().unwrap()["committed"].as_bool(), Some(true));
    assert!(repo.join("new_sub/tasks.jsonl").is_file());

    // Negative: relative escape `../escape.jsonl` still fails closed
    let r_esc = Command::new(env!("CARGO_BIN_EXE_pure-tasks"))
        .current_dir(&repo)
        .args([
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--dst",
            "../escape.jsonl",
            "--commit",
        ])
        .output()
        .unwrap();
    assert_eq!(r_esc.status.code(), Some(2));
    assert!(!root.join("escape.jsonl").exists());

    // P1-3 + P1-4: Immediate symlink parent dir (macOS `/tmp -> /private/tmp`) succeeds for
    // `pure-tasks` AND `pure-task-dispatcher`, while symlink/hardlink leaf & lockfile fail closed.
    #[cfg(unix)]
    {
        let real_tmp = root.join("private_tmp");
        fs::create_dir_all(&real_tmp).unwrap();
        let sym_tmp = root.join("tmp_link");
        symlink(&real_tmp, &sym_tmp).unwrap();

        // Direct child under symlinked dir: `<sym_tmp>/tasks.jsonl`
        let led_direct = sym_tmp.join("tasks.jsonl");
        let r_dir = run_cli(&[
            "add",
            "--ledger",
            led_direct.to_str().unwrap(),
            "--id",
            "mac-1",
            "--title",
            "Under symlink parent",
            "--status",
            "backlog",
            "--repo",
            "pure",
        ]);
        assert_eq!(r_dir.status.code(), Some(0), "{}", stderr_str(&r_dir));
        assert_eq!(
            run_cli(&[
                "set",
                "--ledger",
                led_direct.to_str().unwrap(),
                "--id",
                "mac-1",
                "--priority",
                "p1",
            ])
            .status
            .code(),
            Some(0)
        );
        assert_eq!(
            run_cli(&["check", "--ledger", led_direct.to_str().unwrap()])
                .status
                .code(),
            Some(0)
        );

        // New nested subdir under symlinked dir: `<sym_tmp>/newsub/tasks.jsonl`
        let led_nested = sym_tmp.join("newsub").join("tasks.jsonl");
        let r_nest = run_cli(&[
            "add",
            "--ledger",
            led_nested.to_str().unwrap(),
            "--id",
            "mac-2",
            "--title",
            "Under newsub of symlink parent",
            "--status",
            "backlog",
            "--repo",
            "pure",
        ]);
        assert_eq!(r_nest.status.code(), Some(0), "{}", stderr_str(&r_nest));
        assert_eq!(
            fs::metadata(real_tmp.join("newsub")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&led_nested).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Dispatcher works cleanly when ledger, events, and state live under symlinked parent dir
        let disp_events = sym_tmp.join("events.jsonl");
        let disp_state = sym_tmp.join("sub_state").join("state.json");
        let r_disp = Command::new(env!("CARGO_BIN_EXE_pure-task-dispatcher"))
            .args([
                "--ledger",
                led_direct.to_str().unwrap(),
                "--events",
                disp_events.to_str().unwrap(),
                "--state",
                disp_state.to_str().unwrap(),
                "--no-wakeup",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(r_disp.status.code(), Some(0), "{}", stderr_str(&r_disp));
        let dj = parse_strict(&stdout_str(&r_disp)).unwrap();
        assert_eq!(dj.as_object().unwrap()["emitted_count"].as_u64_exact(), Some(1));
        assert!(real_tmp.join("events.jsonl").is_file());
        assert!(real_tmp.join("sub_state/state.json").is_file());

        // Symlink lockfile rejected fail-closed
        let decoy = root.join("decoy-lock");
        fs::write(&decoy, "").unwrap();
        let locked_led = sym_tmp.join("sym-locked.jsonl");
        symlink(&decoy, sym_tmp.join("sym-locked.jsonl.lock")).unwrap();
        assert_eq!(
            run_cli(&[
                "add",
                "--ledger",
                locked_led.to_str().unwrap(),
                "--id",
                "bad-l",
                "--title",
                "Nope",
                "--status",
                "backlog",
            ])
            .status
            .code(),
            Some(2)
        );
        assert!(!locked_led.exists());

        // Hardlinked lockfile (nlink == 2) rejected fail-closed
        let hl_orig = real_tmp.join("hl-orig");
        fs::write(&hl_orig, "").unwrap();
        let hl_led = sym_tmp.join("hl-locked.jsonl");
        fs::hard_link(&hl_orig, real_tmp.join("hl-locked.jsonl.lock")).unwrap();
        assert_eq!(
            run_cli(&[
                "add",
                "--ledger",
                hl_led.to_str().unwrap(),
                "--id",
                "bad-hl",
                "--title",
                "Nope",
                "--status",
                "backlog",
            ])
            .status
            .code(),
            Some(2)
        );
        assert!(!hl_led.exists());

        // P2-2: Mixed-prefix `--repo-dir <real_repo> --dst <sym_alias_to_repo>/<internal_sym>/<real_nested>/tasks.jsonl --commit`
        // must still detect and reject the internal repo symlink (`rc=2`) without writing!
        let real_nested = repo.join("real_inner").join("nested");
        fs::create_dir_all(&real_nested).unwrap();
        symlink(repo.join("real_inner"), repo.join("internal_sym")).unwrap();
        let sym_repo_alias = root.join("sym_repo_alias");
        symlink(&repo, &sym_repo_alias).unwrap();
        let mixed_bad_dst = sym_repo_alias
            .join("internal_sym")
            .join("nested")
            .join("tasks.jsonl");
        let r_mixed_bad = run_cli(&[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--repo-dir",
            repo.to_str().unwrap(),
            "--dst",
            mixed_bad_dst.to_str().unwrap(),
            "--commit",
        ]);
        assert_eq!(
            r_mixed_bad.status.code(),
            Some(2),
            "internal symlink under mixed prefix must fail closed: {}",
            stderr_str(&r_mixed_bad)
        );
        assert!(!real_nested.join("tasks.jsonl").exists());

        // Positive mixed-prefix check: clean path under symlinked repo alias (no internal symlinks) succeeds!
        let mixed_ok_dst = sym_repo_alias
            .join("real_inner")
            .join("nested")
            .join("ok-tasks.jsonl");
        let r_mixed_ok = run_cli(&[
            "mirror",
            "--ledger",
            ledger.to_str().unwrap(),
            "--repo-dir",
            repo.to_str().unwrap(),
            "--dst",
            mixed_ok_dst.to_str().unwrap(),
            "--commit",
            "--json",
        ]);
        assert_eq!(
            r_mixed_ok.status.code(),
            Some(0),
            "{}",
            stderr_str(&r_mixed_ok)
        );
        let j_mok = parse_strict(&stdout_str(&r_mixed_ok)).unwrap();
        assert_eq!(j_mok.as_object().unwrap()["committed"].as_bool(), Some(true));
        assert!(real_nested.join("ok-tasks.jsonl").is_file());
    }

    let _ = fs::remove_dir_all(&root);
}
