use pure_guard::{
    DEFAULT_CHIEF_MODEL, MODEL_CONFIG_MAX_BYTES, build_child_args, is_valid_model_id,
    read_configured_model, resolve_chief_model,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PIN_A: &str = "fd9b16a7-d71c-42ac-b419-2d18bb4309f3";

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();
    let base = fs::canonicalize(&base).unwrap_or(base);
    let dir = base.join(format!(
        "pure-guard-w8-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn default_chief_model_constant_and_fallback() {
    assert_eq!(DEFAULT_CHIEF_MODEL, "gemini-4-neon-xhigh");
    assert_eq!(MODEL_CONFIG_MAX_BYTES, 256);

    let dir = temp_dir("default-fallback");
    let missing = dir.join("missing-chief-model");
    assert_eq!(
        resolve_chief_model(None, None, None, &missing),
        DEFAULT_CHIEF_MODEL
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn is_valid_model_id_accepts_valid_and_rejects_injection_and_boundaries() {
    let max_len = format!("g{}", "a".repeat(63));
    assert_eq!(max_len.len(), 64);
    let too_long = format!("g{}", "a".repeat(64));
    assert_eq!(too_long.len(), 65);

    for valid in [
        "gemini-4-neon-xhigh",
        "gemini-3.8-flash",
        "ab",
        "9a",
        "model_v1.2-beta",
        "  gemini-4-neon-high  ",
        max_len.as_str(),
    ] {
        assert!(
            is_valid_model_id(valid),
            "expected valid model id: {valid:?}"
        );
    }

    for invalid in [
        "",
        "   ",
        "a",
        too_long.as_str(),
        "--flag",
        "-x",
        "-gemini-4",
        ".hidden",
        "_lead",
        "foo bar",
        "../etc",
        "gemini/4",
        "gemini;id",
        "foo\nbar",
        "foo\tbar",
        "模型-4",
    ] {
        assert!(
            !is_valid_model_id(invalid),
            "expected invalid model id: {invalid:?}"
        );
    }
}

#[test]
fn resolve_chief_model_precedence_and_fallthrough() {
    let dir = temp_dir("precedence");
    let cfg = dir.join("chief-model");
    fs::write(&cfg, "gemini-cfg-model\n").unwrap();

    // CLI > CHIEF_GUARD_MODEL > CHIEF_MODEL > config > default
    assert_eq!(
        resolve_chief_model(
            Some("  gemini-cli-model  "),
            Some("gemini-guard-env"),
            Some("gemini-chief-env"),
            &cfg
        ),
        "gemini-cli-model"
    );
    assert_eq!(
        resolve_chief_model(
            None,
            Some("gemini-guard-env"),
            Some("gemini-chief-env"),
            &cfg
        ),
        "gemini-guard-env"
    );
    assert_eq!(
        resolve_chief_model(None, None, Some("gemini-chief-env"), &cfg),
        "gemini-chief-env"
    );
    assert_eq!(
        resolve_chief_model(None, None, None, &cfg),
        "gemini-cfg-model"
    );

    // Invalid / empty candidates safely fall through to next valid source
    assert_eq!(
        resolve_chief_model(
            Some("--flag"),
            Some("  "),
            Some("gemini-chief-env"),
            &cfg
        ),
        "gemini-chief-env"
    );
    assert_eq!(
        resolve_chief_model(Some("-x"), Some("foo bar"), Some("../etc"), &cfg),
        "gemini-cfg-model"
    );

    // Invalid config also falls through cleanly to default
    fs::write(&cfg, "--inject\n").unwrap();
    assert_eq!(
        resolve_chief_model(Some("a"), Some(""), Some("--bad"), &cfg),
        DEFAULT_CHIEF_MODEL
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_configured_model_parses_comments_whitespace_crlf_and_boundaries() {
    let dir = temp_dir("cfg-parse");

    // Comments, leading whitespace, CRLF
    let crlf = dir.join("crlf-model");
    fs::write(
        &crlf,
        "\r\n  # Chief model override\r\n# another comment\r\n   gemini-4-neon-high   \r\n# trailing\r\n",
    )
    .unwrap();
    assert_eq!(
        read_configured_model(&crlf).as_deref(),
        Some("gemini-4-neon-high")
    );

    // Blank / comment-only file returns None
    let comments_only = dir.join("comments-only");
    fs::write(&comments_only, "\n# only comments\n   \r\n").unwrap();
    assert_eq!(read_configured_model(&comments_only), None);

    // First non-comment candidate invalid fails closed even if line 2 is valid
    let bad_first = dir.join("bad-first");
    fs::write(&bad_first, "# header\n--evil-flag\ngemini-4-neon-high\n").unwrap();
    assert_eq!(read_configured_model(&bad_first), None);

    // Oversize file (> 256 bytes) rejected even with valid first line
    let big = dir.join("big-model");
    let mut big_content = String::from("gemini-4-neon-high\n# ");
    while big_content.len() <= MODEL_CONFIG_MAX_BYTES {
        big_content.push('x');
    }
    assert_eq!(big_content.len(), MODEL_CONFIG_MAX_BYTES + 1);
    fs::write(&big, &big_content).unwrap();
    assert_eq!(read_configured_model(&big), None);

    // Exact 256-byte boundary accepted
    let exact = dir.join("exact-model");
    let mut exact_content = String::from("# pad\ngemini-4-neon-high\n# ");
    let pad = MODEL_CONFIG_MAX_BYTES - exact_content.len();
    exact_content.push_str(&"p".repeat(pad));
    assert_eq!(exact_content.len(), MODEL_CONFIG_MAX_BYTES);
    fs::write(&exact, &exact_content).unwrap();
    assert_eq!(
        read_configured_model(&exact).as_deref(),
        Some("gemini-4-neon-high")
    );

    // Non-UTF-8 rejected
    let non_utf8 = dir.join("non-utf8");
    fs::write(&non_utf8, [0xff, 0xfe, b'\n']).unwrap();
    assert_eq!(read_configured_model(&non_utf8), None);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn read_configured_model_rejects_symlink_fifo_and_dir() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("cfg-hardening");
    let valid = dir.join("valid-model");
    fs::write(&valid, "gemini-4-neon-high\n").unwrap();
    assert_eq!(
        read_configured_model(&valid).as_deref(),
        Some("gemini-4-neon-high")
    );

    // Symlink to valid file refused
    let link = dir.join("model-link");
    symlink(&valid, &link).unwrap();
    assert_eq!(read_configured_model(&link), None);

    // Dangling symlink refused
    let dangling = dir.join("dangling-link");
    symlink(dir.join("does-not-exist"), &dangling).unwrap();
    assert_eq!(read_configured_model(&dangling), None);

    // Directory refused
    let subdir = dir.join("model-dir");
    fs::create_dir_all(&subdir).unwrap();
    assert_eq!(read_configured_model(&subdir), None);

    // FIFO refused without blocking
    let fifo = dir.join("model-fifo");
    let st = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(st.success());
    let (tx, rx) = mpsc::channel();
    let fifo_c = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_configured_model(&fifo_c));
    });
    let fifo_res = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("read_configured_model blocked on FIFO");
    assert_eq!(fifo_res, None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn build_child_args_always_pins_model_across_binaries_and_modes() {
    // agy-safe: boot, resume pinned, resume continue
    assert_eq!(
        build_child_args(
            "/home/u/.local/bin/agy-safe",
            true,
            false,
            "boot prompt",
            None,
            "gemini-4-neon-high"
        ),
        vec![
            "--managed",
            "--model",
            "gemini-4-neon-high",
            "-i",
            "boot prompt",
        ]
    );
    assert_eq!(
        build_child_args(
            "/home/u/.local/bin/agy-safe",
            false,
            false,
            "boot prompt",
            Some(PIN_A),
            "gemini-4-neon-high"
        ),
        vec![
            "--managed",
            "--model",
            "gemini-4-neon-high",
            "--conversation",
            PIN_A,
        ]
    );
    assert_eq!(
        build_child_args(
            "/home/u/.local/bin/agy-safe",
            false,
            true,
            "boot prompt",
            None,
            "  gemini-4-neon-high  "
        ),
        vec!["--managed", "--model", "gemini-4-neon-high", "--continue"]
    );

    // raw agy: boot, resume pinned, resume continue
    assert_eq!(
        build_child_args(
            "/usr/local/bin/agy",
            true,
            false,
            "boot prompt",
            None,
            "gemini-4-neon-xhigh"
        ),
        vec![
            "--dangerously-skip-permissions",
            "--model",
            "gemini-4-neon-xhigh",
            "-i",
            "boot prompt",
        ]
    );
    assert_eq!(
        build_child_args(
            "/usr/local/bin/agy",
            false,
            true,
            "boot prompt",
            Some(PIN_A),
            "gemini-4-neon-xhigh"
        ),
        vec![
            "--dangerously-skip-permissions",
            "--model",
            "gemini-4-neon-xhigh",
            "--conversation",
            PIN_A,
        ]
    );
    assert_eq!(
        build_child_args(
            "/usr/local/bin/agy",
            false,
            true,
            "boot prompt",
            None,
            "gemini-4-neon-xhigh"
        ),
        vec![
            "--dangerously-skip-permissions",
            "--model",
            "gemini-4-neon-xhigh",
            "--continue",
        ]
    );

    // Invalid model inputs fall back safely to DEFAULT_CHIEF_MODEL
    for bad in ["", "   ", "--flag", "-x", "../etc", "foo bar", "a"] {
        let args = build_child_args("/x/agy-safe", false, true, "p", None, bad);
        assert_eq!(
            args,
            vec!["--managed", "--model", DEFAULT_CHIEF_MODEL, "--continue"],
            "invalid model {bad:?} must fall back to DEFAULT_CHIEF_MODEL"
        );
    }
}

#[test]
fn cli_model_flag_validation_and_help() {
    let bin = env!("CARGO_BIN_EXE_chief-guard");

    let help = Command::new(bin).arg("--help").output().expect("run --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("--model"),
        "expected --model in --help output: {help_out}"
    );

    let bad_invocations: &[&[&str]] = &[
        &["--model"],
        &["--model", "--continue"],
        &["--model", "-x"],
        &["--model", "foo bar"],
        &["--model", "../etc"],
        &["--model", "a"],
        &["--model="],
        &["--model=--flag"],
        &["--model=../etc"],
    ];

    for argv in bad_invocations {
        let out = Command::new(bin)
            .args(*argv)
            .env("CHIEF_GUARD_NO_SHELL", "1")
            .output()
            .expect("run chief-guard with invalid --model");
        assert_eq!(
            out.status.code(),
            Some(2),
            "argv={argv:?} expected exit 2, got {:?}, stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).trim().is_empty(),
            "argv={argv:?} expected error message on stderr"
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_runtime_passes_model_warns_on_invalid_and_hot_reloads_config() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let bin = env!("CARGO_BIN_EXE_chief-guard");
    let dir = temp_dir("runtime-model");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let fake_bin_dir = dir.join("bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let fake_agy_safe = fake_bin_dir.join("agy-safe");
    let args_log = dir.join("invocations.log");
    let model_cfg = dir.join("chief-model");
    let stop_file = state_dir.join("chief-guard.stop");

    // Fake agy-safe records every call's args on one line; if NEXT_MODEL_ON_RUN1 is set,
    // writes it to model_cfg on first run and only touches stop_file on second run.
    let stub = r#"#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$FAKE_ARGS_LOG"
count="$(wc -l < "$FAKE_ARGS_LOG" | tr -d '[:space:]')"
if [[ -n "${NEXT_MODEL_ON_RUN1:-}" && "$count" -eq 1 ]]; then
  printf '# hot reloaded\n%s\n' "$NEXT_MODEL_ON_RUN1" > "$CHIEF_GUARD_MODEL_FILE"
  exit 0
fi
: > "$FAKE_STOP_FILE"
exit 0
"#;
    fs::write(&fake_agy_safe, stub).unwrap();
    fs::set_permissions(&fake_agy_safe, fs::Permissions::from_mode(0o755)).unwrap();

    let run_case = |cli_args: &[&str], extra_env: &[(&str, &str)]| -> std::process::Output {
        let _ = fs::remove_file(&args_log);
        let _ = fs::remove_file(&stop_file);
        let mut cmd = Command::new(bin);
        cmd.args(cli_args)
            .env_remove("CHIEF_GUARD_MODEL")
            .env_remove("CHIEF_MODEL")
            .env_remove("NEXT_MODEL_ON_RUN1")
            .env("HOME", &dir)
            .env("CHIEF_GUARD_DIR", &dir)
            .env("CHIEF_GUARD_STATE_DIR", &state_dir)
            .env("CHIEF_GUARD_CONV_FILE", state_dir.join("conv-id"))
            .env("CHIEF_GUARD_ERROR_LOG", state_dir.join("errors.log"))
            .env("CHIEF_GUARD_MODEL_FILE", &model_cfg)
            .env("CHIEF_GUARD_AGY_CMD", &fake_agy_safe)
            .env("CHIEF_GUARD_NO_SHELL", "1")
            .env("CHIEF_GUARD_BACKOFF_SCHEDULE", "0")
            .env("CHIEF_GUARD_RAPID_THRESHOLD", "0")
            .env("FAKE_ARGS_LOG", &args_log)
            .env("FAKE_STOP_FILE", &stop_file);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("spawn chief-guard")
    };

    // Case A: default model when nothing configured
    let _ = fs::remove_file(&model_cfg);
    let out = run_case(&["--continue"], &[]);
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let logged = fs::read_to_string(&args_log).unwrap();
    assert_eq!(
        logged.trim(),
        format!("--managed --model {DEFAULT_CHIEF_MODEL} --continue")
    );

    // Case B: CLI --model= overrides env and config
    fs::write(&model_cfg, "gemini-from-file\n").unwrap();
    let out = run_case(
        &["--continue", "--model=gemini-from-cli"],
        &[("CHIEF_GUARD_MODEL", "gemini-from-env")],
    );
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(&args_log).unwrap().trim(),
        "--managed --model gemini-from-cli --continue"
    );

    // Case C: invalid CHIEF_GUARD_MODEL warns on stderr and falls through to config
    let out = run_case(&["--continue"], &[("CHIEF_GUARD_MODEL", "--evil")]);
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(&args_log).unwrap().trim(),
        "--managed --model gemini-from-file --continue"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("CHIEF_GUARD_MODEL"),
        "expected stderr warning for invalid CHIEF_GUARD_MODEL"
    );

    // Case D: symlink config file warns on stderr and falls back to default
    let real_target = dir.join("real-model");
    fs::write(&real_target, "gemini-symlinked\n").unwrap();
    let _ = fs::remove_file(&model_cfg);
    symlink(&real_target, &model_cfg).unwrap();
    let out = run_case(&["--continue"], &[]);
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(&args_log).unwrap().trim(),
        format!("--managed --model {DEFAULT_CHIEF_MODEL} --continue")
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("warning"),
        "expected stderr warning for symlink model config"
    );

    // Case E: hot-reload config between loop iterations without restarting chief-guard
    let _ = fs::remove_file(&model_cfg);
    fs::write(&model_cfg, "gemini-4-model-one\n").unwrap();
    let out = run_case(
        &["--continue"],
        &[("NEXT_MODEL_ON_RUN1", "gemini-4-model-two")],
    );
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<String> = fs::read_to_string(&args_log)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        lines,
        vec![
            "--managed --model gemini-4-model-one --continue",
            "--managed --model gemini-4-model-two --continue",
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}
