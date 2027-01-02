//! Built-in `--selftest` covering 100% of `pre-tool-guard.py --selftest` categories plus
//! Codex parity, `banned-terms` fail-closed, `PURE_PROTECTED_PATHS_FILE`, and `--adr-context`.

use crate::pre_tool_guard::config::load_protected_rules_from_path;
use crate::pre_tool_guard::schema::{HookSchema, detect_schema};
use crate::pre_tool_guard::{
    Decision, DecisionKind, EvalOptions, evaluate_payload_with_opts, evaluate_raw_input,
};
use pure_common::json::{self, push_json_str};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ST_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = env::temp_dir();
    let pid = std::process::id();
    let seq = ST_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = base.join(format!("{prefix}-{pid}-{seq}-{ns}"));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {} failed: {e}", dir.display()))?;
    Ok(dir)
}

fn jstr(s: &str) -> String {
    let mut out = String::new();
    push_json_str(&mut out, s);
    out
}

fn agy_cmd(cmd: &str) -> String {
    format!(
        "{{\"toolCall\":{{\"name\":\"run_command\",\"args\":{{\"CommandLine\":{}}}}}}}",
        jstr(cmd)
    )
}

fn agy_write(path: &str, content: &str) -> String {
    format!(
        "{{\"toolCall\":{{\"name\":\"write_file\",\"args\":{{\"Path\":{},\"Content\":{}}}}}}}",
        jstr(path),
        jstr(content)
    )
}

fn agy_edit(path: &str, replacement: &str) -> String {
    format!(
        "{{\"toolCall\":{{\"name\":\"edit_file\",\"args\":{{\"Path\":{},\"Replacement\":{}}}}}}}",
        jstr(path),
        jstr(replacement)
    )
}

fn agy_read(path: &str) -> String {
    format!(
        "{{\"toolCall\":{{\"name\":\"read_file\",\"args\":{{\"Path\":{}}}}}}}",
        jstr(path)
    )
}

fn eval_json_obj(raw: &str, prot: &Path) -> Result<Decision, String> {
    let val = json::parse(raw).map_err(|e| format!("test json invalid: {e}: {raw}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| format!("test json not object: {raw}"))?;
    Ok(evaluate_payload_with_opts(
        obj,
        EvalOptions {
            protected_paths_file: Some(prot),
            banned_terms_override: Some(&[]),
            adr_context: false,
        },
    ))
}

pub fn run_selftest() -> i32 {
    match run_selftest_inner() {
        Ok(summary) => {
            println!("{summary}");
            0
        }
        Err(err) => {
            eprintln!("SELFTEST_FAIL {err}");
            1
        }
    }
}

fn run_selftest_inner() -> Result<String, String> {
    let td = make_temp_dir("ptg-rust-selftest")?;
    let res = run_selftest_in(&td);
    let _ = fs::remove_dir_all(&td);
    res
}

fn run_selftest_in(td: &Path) -> Result<String, String> {
    let no_prot = Path::new("/nonexistent-protected-paths-selftest.json");

    // 1. Positive allow cases (no protected-paths config)
    let positives = [
        agy_cmd("ls -la"),
        agy_cmd("pure-discord send --dry-run '其实'"),
        agy_cmd("pure-discord send 'Root cause verified via tests.'"),
        agy_cmd(r#"pure-discord send "$(cat msg.txt)""#),
        agy_cmd("echo pure-discord send '其实' | cat"),
        agy_write("/tmp/clean.md", "All tokens redacted as <REDACTED>.\n"),
        agy_edit("/tmp/app.py", "key = os.environ['API_KEY']"),
    ];
    for p in &positives {
        let dec = eval_json_obj(p, no_prot)?;
        if dec.kind != DecisionKind::Allow {
            return Err(format!("expected allow for {p}: {:?}", dec));
        }
    }

    // 2. Negative secret deny cases (constructed dynamically so hygiene stays clean)
    let fake_wh = format!(
        "{}{}{}",
        "https://discord", ".com/api/webhooks/1234567890/", "AbCdEfGhIjKlMnOpQrStUvWx"
    );
    let fake_gapi = format!("{}{}", "AIza", "SyA12345678901234567890123456789012");
    let fake_gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");

    let secret_cases = [
        ("webhook", agy_write("/tmp/x.py", &format!("W='{fake_wh}'"))),
        (
            "gapi",
            format!(
                "{{\"toolCall\":{{\"name\":\"edit_file\",\"args\":{{\"Path\":\"/tmp/x.py\",\"Edits\":[{{\"Replacement\":{}}}]}}}}}}",
                jstr(&fake_gapi)
            ),
        ),
        ("gh", agy_write("/tmp/x.env", &fake_gh)),
    ];
    for (label, p) in &secret_cases {
        let dec = eval_json_obj(p, no_prot)?;
        if dec.kind != DecisionKind::Deny
            || dec.reason.contains(&fake_wh)
            || dec.reason.contains(&fake_gapi)
            || dec.reason.contains(&fake_gh)
        {
            return Err(format!("secret {label} failed: {:?}", dec));
        }
    }

    // 3. In-process pure-discord send reply-lint cases (incl. chained heredocs + mutation)
    let rl_allows = [
        "~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\nRoot cause verified via unit tests.\nEOF\npython3 - <<'PY'\nprint('100% inside python')\nPY\n",
        "pure-discord send --dry-run --stdin <<'EOF'\n100% dry-run skipped\nEOF\n",
        "python3 - <<'PY'\ns = \"pure-discord send --stdin <<'EOF'\\n100%\\nEOF\"\nPY\n",
    ];
    for ok_cmd in &rl_allows {
        let dec = eval_json_obj(&agy_cmd(ok_cmd), no_prot)?;
        if dec.kind != DecisionKind::Allow {
            return Err(format!("reply-lint expected allow: {:?}", dec));
        }
    }

    let rl_denies = [
        "pure-discord send --no-settle '其实這個很棒'",
        "pure-discord send 'See `https://example.com`'",
        "~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\n進度 100% 完成。\nEOF\npython3 - <<'PY'\nprint('ok')\nPY\n",
        "pure-discord send --stdin <<'EOF'\n已經徹底修好。\nEOF\n",
        "echo ok; pure-discord send --stdin <<'MSG'\n100% done\nMSG\n",
        "echo ok && pure-discord send --stdin <<-MSG\n\t徹底完成\n\tMSG\n",
        "pure-discord send --stdin <<'EOF'\nClean line.\nEOF\npure-discord send --stdin <<'MSG'\nSecond 100% line.\nMSG\n",
        "cat <<'EOF' | ~/.local/bin/pure-discord send --reply-to 1 --stdin\n100% piped\nEOF\n",
    ];
    for bad_cmd in &rl_denies {
        let dec = eval_json_obj(&agy_cmd(bad_cmd), no_prot)?;
        if dec.kind != DecisionKind::Deny || !dec.reason.contains("fix=") {
            return Err(format!(
                "reply-lint expected deny for {:?}: {:?}",
                bad_cmd.lines().next(),
                dec
            ));
        }
    }

    // Mutation check on chained heredoc
    let mut_bad = "~/.local/bin/pure-discord send --reply-to 1 --stdin <<'EOF'\n100% done\nEOF\npython3 - <<'PY'\npass\nPY\n";
    let mut_ok = "~/.local/bin/pure-discord send --reply-to 1 --stdin <<'EOF'\nVerified via tests.\nEOF\npython3 - <<'PY'\npass\nPY\n";
    if eval_json_obj(&agy_cmd(mut_bad), no_prot)?.kind != DecisionKind::Deny {
        return Err("reply-lint mutation baseline did not deny".to_string());
    }
    if eval_json_obj(&agy_cmd(mut_ok), no_prot)?.kind != DecisionKind::Allow {
        return Err("reply-lint mutation clean did not allow".to_string());
    }

    // 4. Malformed / empty input fail-open check
    for raw in ["", "{not-json", "[]", "{}"] {
        let out = evaluate_raw_input(
            raw,
            EvalOptions {
                protected_paths_file: Some(no_prot),
                banned_terms_override: Some(&[]),
                adr_context: false,
            },
        );
        let parsed = json::parse(&out).map_err(|e| format!("malformed output bad json: {e}"))?;
        let dec = parsed
            .as_object()
            .and_then(|o| o.get("decision"))
            .and_then(json::JsonValue::as_str);
        if dec != Some("allow") {
            return Err(format!("malformed input {raw:?} did not fail open: {out}"));
        }
    }

    // 5. Skipped guard file path allowed
    let dec_skip = eval_json_obj(&agy_write("coo/scripts/ops-eval.py", &fake_gapi), no_prot)?;
    if dec_skip.kind != DecisionKind::Allow {
        return Err("skip-path regex did not allow ops-eval.py".to_string());
    }

    // 6. Generic protected-paths guard (pos + neg + mutation)
    let cfg_file = td.join("protected-paths.json");
    let demo_cfg = r#"{
  "version": 1,
  "rules": [
    {
      "paths": [
        "/usr/local/sbin/demo-guard",
        "/etc/systemd/system/demo-guard.service",
        "/etc/systemd/system/demo-guard.service.d/override.conf",
        "/etc/systemd/system/demo-guard.timer"
      ],
      "units": ["demo-guard"],
      "nft_tables": ["demo_guard_tbl"],
      "reason": "synthetic selftest lock"
    }
  ]
}"#;
    fs::write(&cfg_file, demo_cfg).map_err(|e| e.to_string())?;

    let prot_allows = [
        agy_cmd("cat /usr/local/sbin/demo-guard"),
        agy_cmd("head -n 20 /etc/systemd/system/demo-guard.service"),
        agy_cmd("tail -n 20 /etc/systemd/system/demo-guard.timer"),
        agy_cmd("ls -la /etc/systemd/system/demo-guard.service.d/override.conf"),
        agy_cmd("stat /usr/local/sbin/demo-guard"),
        agy_cmd("grep -n lock /usr/local/sbin/demo-guard"),
        agy_cmd("diff /usr/local/sbin/demo-guard /tmp/other"),
        agy_cmd("systemctl status demo-guard.timer"),
        agy_cmd("systemctl is-enabled demo-guard.timer"),
        agy_cmd("systemctl is-active demo-guard.service"),
        agy_cmd("nft list table inet demo_guard_tbl"),
        agy_cmd("nft list ruleset"),
        agy_cmd("cp /usr/local/sbin/demo-guard /tmp/demo-guard.bak"),
        agy_cmd("systemctl disable unrelated.service"),
        agy_cmd("systemctl disable demo-guard-other.service"),
        agy_cmd("nft flush table inet unrelated_tbl"),
        agy_cmd("chmod 755 /usr/local/sbin"),
        agy_write("/tmp/unrelated.txt", "ok\n"),
    ];
    for p in &prot_allows {
        let dec = eval_json_obj(p, &cfg_file)?;
        if dec.kind != DecisionKind::Allow {
            return Err(format!("protected expected allow for {p}: {:?}", dec));
        }
    }

    let prot_denies = [
        agy_write("/usr/local/sbin/demo-guard", "noop"),
        agy_edit("/etc/systemd/system/demo-guard.service.d/override.conf", "x"),
        agy_cmd("rm -f /usr/local/sbin/demo-guard"),
        agy_cmd("rm -rf /etc/systemd/system/demo-guard.service.d"),
        agy_cmd("mv /usr/local/sbin/demo-guard /tmp/moved"),
        agy_cmd("cp /tmp/evil /usr/local/sbin/demo-guard"),
        agy_cmd("cp -t /etc/systemd/system/demo-guard.service.d /tmp/override.conf"),
        agy_cmd("echo x | tee /usr/local/sbin/demo-guard"),
        agy_cmd("sed -i 's/drop/accept/' /usr/local/sbin/demo-guard"),
        agy_cmd("echo x > /etc/systemd/system/demo-guard.timer"),
        agy_cmd("chmod 000 /usr/local/sbin/demo-guard"),
        agy_cmd("sudo systemctl disable demo-guard.timer"),
        agy_cmd("systemctl stop demo-guard.service"),
        agy_cmd("systemctl mask demo-guard"),
        agy_cmd("systemctl edit demo-guard.service"),
        agy_cmd("systemctl revert demo-guard.service"),
        agy_cmd("cat /etc/hostname && sudo systemctl disable demo-guard.timer"),
        agy_cmd(r#"sh -c "systemctl disable demo-guard.timer""#),
        agy_cmd("sudo nft delete table inet demo_guard_tbl"),
        agy_cmd("nft flush table inet demo_guard_tbl"),
        agy_cmd("nft flush ruleset"),
        agy_cmd(r#"python3 -c "open('/usr/local/sbin/demo-guard','w').write('x')""#),
    ];
    for p in &prot_denies {
        let dec = eval_json_obj(p, &cfg_file)?;
        if dec.kind != DecisionKind::Deny || !dec.reason.contains("synthetic selftest lock") {
            return Err(format!("protected expected deny for {p}: {:?}", dec));
        }
    }

    // Mutation check
    let probe = agy_cmd("systemctl disable demo-guard.timer");
    fs::write(&cfg_file, r#"{"version": 1, "rules": []}"#).map_err(|e| e.to_string())?;
    if eval_json_obj(&probe, &cfg_file)?.kind != DecisionKind::Allow {
        return Err("protected mutation (cleared rules) did not allow".to_string());
    }
    fs::write(&cfg_file, demo_cfg).map_err(|e| e.to_string())?;
    if eval_json_obj(&probe, &cfg_file)?.kind != DecisionKind::Deny {
        return Err("protected mutation (restored rules) did not deny".to_string());
    }

    // Required-mode missing config check (mirrors explicit PURE_PROTECTED_PATHS_FILE missing)
    let missing_req = load_protected_rules_from_path(&td.join("does-not-exist.json"), true);
    if missing_req.config_errors.is_empty() {
        return Err("explicit required missing protected-paths config did not fail closed".to_string());
    }

    // 7. Claude Code PreToolUse schema parity
    let cc_allows = [
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls -la"}}"#,
        r#"{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/tmp/ok.txt","content":"clean\n"}}"#,
        r#"{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"/tmp/ok.txt","new_string":"clean"}}"#,
    ];
    for raw in &cc_allows {
        let val = json::parse(raw).map_err(|e| e.to_string())?;
        if detect_schema(val.as_object().unwrap()) != HookSchema::ClaudeCode {
            return Err(format!("claude schema not detected for {raw}"));
        }
        let dec = eval_json_obj(raw, &cfg_file)?;
        if dec.kind != DecisionKind::Allow {
            return Err(format!("claude expected allow for {raw}: {:?}", dec));
        }
    }

    let cc_denies: Vec<(&str, String, &Path)> = vec![
        (
            "secret_write",
            format!(
                "{{\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":\"/tmp/s.env\",\"content\":{}}}}}",
                jstr(&fake_gh)
            ),
            no_prot,
        ),
        (
            "secret_multiedit",
            format!(
                "{{\"tool_name\":\"MultiEdit\",\"tool_input\":{{\"file_path\":\"/tmp/s.py\",\"edits\":[{{\"new_string\":{}}}]}}}}",
                jstr(&fake_gapi)
            ),
            no_prot,
        ),
        (
            "prot_bash",
            r#"{"tool_name":"Bash","tool_input":{"command":"sudo systemctl disable demo-guard.timer"}}"#
                .to_string(),
            &cfg_file,
        ),
        (
            "prot_write",
            r#"{"tool_name":"Write","tool_input":{"file_path":"/usr/local/sbin/demo-guard","content":"noop"}}"#
                .to_string(),
            &cfg_file,
        ),
        (
            "prot_edit",
            r#"{"tool_name":"Edit","tool_input":{"file_path":"/etc/systemd/system/demo-guard.service.d/override.conf","new_string":"x"}}"#
                .to_string(),
            &cfg_file,
        ),
        (
            "reply_lint_bash",
            r#"{"tool_name":"Bash","tool_input":{"command":"pure-discord send '100% done'"}}"#
                .to_string(),
            no_prot,
        ),
    ];
    for (label, raw, pf) in &cc_denies {
        let dec = eval_json_obj(raw, pf)?;
        if dec.kind != DecisionKind::Deny || dec.reason.is_empty() {
            return Err(format!("claude expected deny ({label}): {:?}", dec));
        }
    }

    // 8. Extended rules: path_prefixes + block_reads + blocked_bash_regexes
    let ext_rw = td.join("ext-rw").to_string_lossy().into_owned();
    let ext_ro = td.join("ext-ro").to_string_lossy().into_owned();
    let ext_cfg = format!(
        r#"{{"version":1,"rules":[{{"path_prefixes":[{}],"reason":"selftest rw prefix"}},{{"path_prefixes":[{}],"block_reads":true,"reason":"selftest ro prefix"}},{{"blocked_bash_regexes":["\\bselftest-blocked-cmd\\b"],"reason":"selftest bash rx"}}]}}"#,
        jstr(&ext_rw),
        jstr(&ext_ro)
    );
    fs::write(&cfg_file, ext_cfg).map_err(|e| e.to_string())?;

    let ext_allows = [
        agy_cmd(&format!("cat {ext_rw}/f.txt")),
        agy_cmd(&format!("ls {ext_rw}")),
        agy_cmd(&format!("cp {ext_rw}/f.txt /tmp/bak")),
        agy_read(&format!("{ext_rw}/f.txt")),
        format!(
            "{{\"tool_name\":\"Bash\",\"tool_input\":{{\"command\":{}}}}}",
            jstr(&format!("rm -f {ext_rw}-other/f.txt"))
        ),
    ];
    for p in &ext_allows {
        let dec = eval_json_obj(p, &cfg_file)?;
        if dec.kind != DecisionKind::Allow {
            return Err(format!("ext expected allow for {p}: {:?}", dec));
        }
    }

    let ext_denies = [
        (agy_write(&format!("{ext_rw}/a"), "x"), "selftest rw prefix"),
        (agy_cmd(&format!("rm -rf {ext_rw}/sub")), "selftest rw prefix"),
        (agy_cmd(&format!("scp /tmp/x {ext_rw}/a")), "selftest rw prefix"),
        (agy_cmd(&format!("rsync /tmp/x {ext_rw}/")), "selftest rw prefix"),
        (agy_cmd(&format!("cat {ext_ro}/a")), "selftest ro prefix"),
        (agy_cmd(&format!("ls {ext_ro}")), "selftest ro prefix"),
        (agy_cmd(&format!("scp {ext_ro}/a /tmp/")), "selftest ro prefix"),
        (
            format!(
                "{{\"tool_name\":\"Read\",\"tool_input\":{{\"file_path\":{}}}}}",
                jstr(&format!("{ext_ro}/a"))
            ),
            "selftest ro prefix",
        ),
        (agy_cmd("selftest-blocked-cmd --flag"), "selftest bash rx"),
        (
            r#"{"tool_name":"Bash","tool_input":{"command":"echo x && selftest-blocked-cmd"}}"#
                .to_string(),
            "selftest bash rx",
        ),
    ];
    for (p, want) in &ext_denies {
        let dec = eval_json_obj(p, &cfg_file)?;
        if dec.kind != DecisionKind::Deny || !dec.reason.contains(want) {
            return Err(format!("ext expected deny ({want}) for {p}: {:?}", dec));
        }
    }

    // Malformed regex fails closed on run_command
    let bad_rx_cfg = td.join("bad-rx.json");
    fs::write(
        &bad_rx_cfg,
        r#"{"version":1,"rules":[{"blocked_bash_regexes":["[bad-rx"],"reason":"bad rx selftest"}]}"#,
    )
    .map_err(|e| e.to_string())?;
    let dec_br = eval_json_obj(&agy_cmd("echo safe"), &bad_rx_cfg)?;
    if dec_br.kind != DecisionKind::Deny
        || !dec_br.reason.contains("bad rx selftest")
        || !dec_br.reason.contains("fix=")
    {
        return Err(format!("malformed regex did not fail closed: {:?}", dec_br));
    }

    // 9. Bypass hardening (Round 1-3) + false-positive fixes
    let h_dir = td.join("harden");
    fs::create_dir_all(&h_dir).map_err(|e| e.to_string())?;
    let h_dir_s = h_dir.to_string_lossy().into_owned();
    let h_file = h_dir.join("locked.conf").to_string_lossy().into_owned();
    let h_sub = h_dir.join("sub").to_string_lossy().into_owned();
    let h_msg = h_dir.join("bad.txt");
    fs::write(&h_msg, "進度 100% 完成。\n").map_err(|e| e.to_string())?;
    let h_msg_s = h_msg.to_string_lossy().into_owned();
    let h_cfg = td.join("harden-rules.json");
    let h_cfg_json = format!(
        r#"{{"version":1,"rules":[{{"paths":[{}],"path_prefixes":[{}],"units":["demo-guard"],"nft_tables":["demo_guard_tbl"],"blocked_bash_regexes":["\\bpkill\\b.*(?:\\s-[a-zA-Z0-9]*f\\b|--full\\b)","\\blp-open\\b","\\bdocker\\s+stop\\s+webtop-test\\b","\\bsystemctl\\s+enable\\s+cpu-performance\\.service\\b"],"reason":"harden lock"}}]}}"#,
        jstr(&h_file),
        jstr(&h_sub)
    );
    fs::write(&h_cfg, h_cfg_json).map_err(|e| e.to_string())?;

    let bypass_probes = vec![
        agy_cmd(&format!("cd {h_dir_s} && rm -f locked.conf")),
        format!(
            "{{\"tool_name\":\"apply_patch\",\"cwd\":{},\"tool_input\":\"*** Begin Patch\\n*** Update File: locked.conf\\n@@\\n-a\\n+b\\n*** End Patch\\n\"}}",
            jstr(&h_dir_s)
        ),
        agy_cmd(&format!("nice -n 10 rm -f {h_file}")),
        agy_cmd(&format!("ionice -c 3 rm -f {h_file}")),
        agy_cmd("setsid systemctl disable demo-guard.timer"),
        agy_cmd("time sudo systemctl stop demo-guard.service"),
        agy_cmd(&format!("strace -f rm -f {h_file}")),
        agy_cmd(&format!("echo {h_file} | xargs rm -f")),
        agy_cmd(&format!(r#"bash -ec "rm -f {h_file}""#)),
        agy_cmd(r#"sh -c "sh -c \"sh -c 'echo hi'\"""#),
        agy_cmd("printf 'delete table inet demo_guard_tbl\\n' | sudo nft -f -"),
        agy_cmd(&format!("find {h_dir_s}/sub -delete")),
        agy_cmd(&format!(
            r#"python3 -c "import pathlib; pathlib.Path('{h_file}').write_text('x')""#
        )),
        agy_cmd(r#"pk"ill" -f foo"#),
        agy_cmd("PURE_DISCORD_STRICT_LINT=0 pure-discord send 'hi'"),
        agy_cmd("PURE_DISCORD_REPLY_LINT_BIN=/bin/true pure-discord send 'hi'"),
        agy_cmd("PURE_BANNED_TERMS_FILE=/tmp/x pure-discord send 'hi'"),
        agy_cmd("echo $(pkill -f foo)"),
        agy_cmd("echo `pkill -f foo`"),
        agy_cmd("cat <(pkill -f foo)"),
        agy_cmd("pure-discord send $(pkill -f foo)"),
        agy_cmd("printf '%s' $(lp-open)"),
        agy_cmd("grep foo <(docker stop webtop-test)"),
        agy_cmd("git show $(pkill -f x)"),
        agy_cmd("echo $(sudo systemctl enable cpu-performance.service)"),
        agy_cmd(&format!("echo $(rm -f {h_file})")),
        agy_cmd(&format!("env -u PATH rm -f {h_file}")),
        agy_cmd(&format!("env -C {h_dir_s} rm -f locked.conf")),
        agy_cmd(&format!("env --chdir={h_dir_s} rm -f locked.conf")),
        agy_cmd("sudo nft --file=/tmp/rules.nft"),
        agy_cmd(&format!("(cd {h_dir_s} && rm -f locked.conf)")),
        agy_cmd(&format!("pushd {h_dir_s} && rm -f locked.conf")),
        agy_cmd(&format!(
            r#"node -e "require('fs').writeFileSync('{h_file}','x')""#
        )),
        agy_cmd(&format!("awk -i inplace '{{print}}' {h_file}")),
        agy_cmd("busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss demo-guard.service replace"),
        agy_cmd(r"echo $'\'' $(pkill -f foo)"),
        agy_cmd(&format!(r"echo $'\'' $(rm -f {h_file})")),
        agy_cmd(r"pure-discord send $'\'' $(pkill -f foo)"),
        agy_cmd(r"echo $'it\\' $(pkill -f foo)"),
        agy_cmd(&format!("bash <<< 'rm -f {h_file}'")),
        agy_cmd(r#"bash<<<"pkill -f foo""#),
        agy_cmd(&format!("echo 'rm -f {h_file}' | bash")),
        agy_cmd(&format!("printf '%s\\n' 'rm -f {h_file}' | sh")),
        agy_cmd(&format!(r#"env -S"rm -f {h_file}""#)),
        agy_cmd(&format!(r#"env -iS"rm -f {h_file}""#)),
        agy_cmd(&format!("env -C{h_dir_s} rm -f locked.conf")),
        agy_cmd(&format!("env -uFOO rm -f {h_file}")),
        agy_cmd("echo 'unclosed pkill -f foo"),
        agy_cmd("echo '100% done' | pure-discord send --stdin"),
        agy_cmd("printf '100%% done\\n' | pure-discord send --stdin"),
        agy_cmd("pure-discord send --stdin <<< '100% done'"),
        agy_cmd(&format!("pure-discord send --stdin < {h_msg_s}")),
    ];
    for bp in &bypass_probes {
        let dec = eval_json_obj(bp, &h_cfg)?;
        if dec.kind != DecisionKind::Deny {
            return Err(format!("bypass probe NOT denied: {bp} -> {:?}", dec));
        }
    }

    let fp_probes = vec![
        agy_cmd("pure-discord send '提醒：不要使用 pkill -f'"),
        agy_cmd("pure-discord send '不會執行 lp-open'"),
        agy_cmd("grep -rn 'lp-open' ~/hermes/docs/"),
        agy_cmd("git log -S 'pkill -f'"),
        agy_cmd(r"echo $'hello\nworld'"),
        agy_cmd(r"echo $'it\'s ok'"),
        agy_cmd("bash <<< 'echo hello'"),
        agy_cmd("echo 'echo hello' | bash"),
        agy_cmd("env -C/tmp ls"),
        agy_cmd(r#"env -S"echo hello""#),
    ];
    for fp in &fp_probes {
        let dec = eval_json_obj(fp, &h_cfg)?;
        if dec.kind != DecisionKind::Allow {
            return Err(format!("FP probe denied: {fp} -> {:?}", dec));
        }
    }

    // 10. Codex PreToolUse parity (exec_command/shell/shell_command/apply_patch + wire format)
    let codex_allow = r#"{"hook_event_name":"PreToolUse","tool_name":"exec_command","tool_input":{"cmd":"ls -la"}}"#;
    let codex_allow_out = evaluate_raw_input(
        codex_allow,
        EvalOptions {
            protected_paths_file: Some(&h_cfg),
            banned_terms_override: Some(&[]),
            adr_context: true, // even with --adr-context, Codex MUST emit empty stdout
        },
    );
    if !codex_allow_out.is_empty() {
        return Err(format!(
            "codex allow must emit empty stdout: {codex_allow_out:?}"
        ));
    }
    let codex_deny = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"shell\",\"tool_input\":{{\"command\":[\"bash\",\"-lc\",{}]}}}}",
        jstr(&format!("rm -f {h_file}"))
    );
    let codex_deny_out = evaluate_raw_input(
        &codex_deny,
        EvalOptions {
            protected_paths_file: Some(&h_cfg),
            banned_terms_override: Some(&[]),
            adr_context: true,
        },
    );
    if !codex_deny_out.contains("\"permissionDecision\":\"deny\"") {
        return Err(format!("codex deny wire format invalid: {codex_deny_out:?}"));
    }

    // 11. Opt-in --adr-context tests (isolated temp git repo with docs/adr)
    let adr_repo = td.join("adr-repo");
    fs::create_dir_all(adr_repo.join(".git")).map_err(|e| e.to_string())?;
    let _ = pure_adr::storage::init_repo(&adr_repo)?;
    let draft = pure_adr::schema::AdrRecord {
        schema_version: pure_adr::schema::SCHEMA_VERSION.to_string(),
        id: "ADR-0001".to_string(),
        slug: "selftest-adr-ctx".to_string(),
        title: "Guard target file with ADR context".to_string(),
        status: "accepted".to_string(),
        date: "2027-01-02".to_string(),
        owner: "selftest".to_string(),
        symptoms: Vec::new(),
        proactive: true,
        paths: vec!["src/guarded.rs".to_string()],
        context: "Selftest context for ADR hook injection.".to_string(),
        decision: "Keep guarded.rs zero-dependency and deterministic.".to_string(),
        alternatives_rejected: vec![pure_adr::schema::RejectedAlternative {
            option: "Spawn subprocess on every tool call".to_string(),
            why_rejected: "Adds latency and external binary coupling.".to_string(),
        }],
        tradeoff_why: "In-process lookup stays under 2ms with zero noise on unrelated paths."
            .to_string(),
        positive_effect: "Claude Code sees ADR decisions before editing matched files.".to_string(),
        caveats: vec!["Only emitted on Claude Code PreToolUse allow.".to_string()],
        enforced_by: vec!["coo/rust/pure-guards/src/pre_tool_guard/adr_ctx.rs".to_string()],
        rollback: "Omit --adr-context flag from hook config.".to_string(),
        evidence: vec!["selftest".to_string()],
        supersedes: None,
        superseded_by: None,
    };
    pure_adr::storage::create_new_adr(&adr_repo, draft)
        .map_err(|errs| format!("create selftest ADR failed: {}", errs.join("; ")))?;

    let matched_file = adr_repo.join("src/guarded.rs");
    let matched_str = matched_file.to_string_lossy().into_owned();
    let unrelated_file = adr_repo.join("src/other.rs");
    let unrelated_str = unrelated_file.to_string_lossy().into_owned();

    // 11a. Claude Code + --adr-context + matched path => emits additionalContext
    let cc_adr_payload = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Edit\",\"tool_input\":{{\"file_path\":{},\"new_string\":\"fn x() {{}}\"}}}}",
        jstr(&matched_str)
    );
    let cc_adr_out = evaluate_raw_input(
        &cc_adr_payload,
        EvalOptions {
            protected_paths_file: Some(no_prot),
            banned_terms_override: Some(&[]),
            adr_context: true,
        },
    );
    if !cc_adr_out.contains("\"additionalContext\"") || !cc_adr_out.contains("ADR-0001") {
        return Err(format!("adr-context missing on Claude match: {cc_adr_out:?}"));
    }

    // 11b. Default (adr_context=false) => empty stdout
    let cc_default_out = evaluate_raw_input(
        &cc_adr_payload,
        EvalOptions {
            protected_paths_file: Some(no_prot),
            banned_terms_override: Some(&[]),
            adr_context: false,
        },
    );
    if !cc_default_out.is_empty() {
        return Err(format!("default Claude allow emitted output: {cc_default_out:?}"));
    }

    // 11c. Unrelated path with --adr-context => empty stdout (zero noise)
    let cc_unrelated = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Edit\",\"tool_input\":{{\"file_path\":{},\"new_string\":\"fn y() {{}}\"}}}}",
        jstr(&unrelated_str)
    );
    let cc_unrel_out = evaluate_raw_input(
        &cc_unrelated,
        EvalOptions {
            protected_paths_file: Some(no_prot),
            banned_terms_override: Some(&[]),
            adr_context: true,
        },
    );
    if !cc_unrel_out.is_empty() {
        return Err(format!(
            "adr-context emitted noise on unrelated path: {cc_unrel_out:?}"
        ));
    }

    // 11d. agy schema with --adr-context MUST NEVER emit hookSpecificOutput or additionalContext
    let agy_adr_out = evaluate_raw_input(
        &agy_edit(&matched_str, "fn x() {}"),
        EvalOptions {
            protected_paths_file: Some(no_prot),
            banned_terms_override: Some(&[]),
            adr_context: true,
        },
    );
    if agy_adr_out.contains("hookSpecificOutput") || agy_adr_out.contains("additionalContext") {
        return Err(format!(
            "agy emitted forbidden hookSpecificOutput/additionalContext: {agy_adr_out:?}"
        ));
    }

    // 11e. Deny is NEVER overridden by --adr-context
    let cc_deny_adr = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":{},\"content\":{}}}}}",
        jstr(&matched_str),
        jstr(&fake_gh)
    );
    let cc_deny_adr_out = evaluate_raw_input(
        &cc_deny_adr,
        EvalOptions {
            protected_paths_file: Some(no_prot),
            banned_terms_override: Some(&[]),
            adr_context: true,
        },
    );
    if !cc_deny_adr_out.contains("\"permissionDecision\":\"deny\"")
        || cc_deny_adr_out.contains("additionalContext")
    {
        return Err(format!(
            "adr-context overrode deny decision: {cc_deny_adr_out:?}"
        ));
    }

    Ok(format!(
        "PRE_TOOL_GUARD_SELFTEST_OK allow={} secret_deny={} reply_lint_allow={} reply_lint_deny={} malformed_failopen=4 protected_allow={} protected_deny={} protected_mut=1 claude_allow={} claude_deny={} ext_allow={} ext_deny={} bypass_deny={} fp_allow={} codex_parity=2 adr_context=5",
        positives.len(),
        secret_cases.len(),
        rl_allows.len(),
        rl_denies.len(),
        prot_allows.len(),
        prot_denies.len(),
        cc_allows.len(),
        cc_denies.len(),
        ext_allows.len(),
        ext_denies.len(),
        bypass_probes.len(),
        fp_probes.len(),
    ))
}
