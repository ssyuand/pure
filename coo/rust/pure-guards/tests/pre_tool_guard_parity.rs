//! Self-contained native Rust guard vectors, fail-closed, banned-terms, `--adr-context`,
//! and Round-1/Round-2 Dual-Axis security hardening tests for `pure-pre-tool-guard`.

use pure_common::json::{self, JsonValue, push_json_str};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("locate repo root from CARGO_MANIFEST_DIR")
        .to_path_buf()
}

fn rust_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pure-pre-tool-guard"))
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let base = env::temp_dir();
    let pid = std::process::id();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = base.join(format!("{prefix}-{pid}-{seq}-{ns}"));
    fs::create_dir_all(&dir).expect("create tempdir");
    dir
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

fn cc_bash(cmd: &str) -> String {
    format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{{\"command\":{}}}}}",
        jstr(cmd)
    )
}

fn cc_write(path: &str, content: &str) -> String {
    format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":{},\"content\":{}}}}}",
        jstr(path),
        jstr(content)
    )
}

fn cc_edit(path: &str, new_str: &str) -> String {
    format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Edit\",\"tool_input\":{{\"file_path\":{},\"new_string\":{}}}}}",
        jstr(path),
        jstr(new_str)
    )
}

fn cc_read(path: &str) -> String {
    format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"tool_input\":{{\"file_path\":{}}}}}",
        jstr(path)
    )
}

fn run_bin(
    program: &Path,
    args: &[&str],
    stdin_data: &str,
    home: &Path,
    extra_env: &[(&str, Option<&str>)],
) -> (i32, String, String) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("HOME", home)
        .env_remove("PURE_PROTECTED_PATHS_FILE")
        .env_remove("PURE_BANNED_TERMS_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    let mut child = cmd.spawn().expect("spawn hook binary");
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_data.as_bytes());
    }
    let out = child.wait_with_output().expect("wait hook binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Parses hook stdout into `"allow" | "deny"` and asserts strict wire-schema invariants.
fn classify_wire_output(stdout: &str, expect_claude_or_codex: bool, label: &str) -> &'static str {
    if stdout.trim().is_empty() {
        assert!(
            expect_claude_or_codex,
            "[{label}] agy schema must never return empty stdout"
        );
        return "allow";
    }
    let val = json::parse(stdout)
        .unwrap_or_else(|e| panic!("[{label}] invalid hook JSON ({e}): {stdout:?}"));
    let obj = val
        .as_object()
        .unwrap_or_else(|| panic!("[{label}] hook JSON not object: {stdout:?}"));
    if expect_claude_or_codex {
        let hso = obj
            .get("hookSpecificOutput")
            .and_then(JsonValue::as_object)
            .unwrap_or_else(|| panic!("[{label}] missing hookSpecificOutput: {stdout:?}"));
        assert_eq!(
            hso.get("hookEventName").and_then(JsonValue::as_str),
            Some("PreToolUse"),
            "[{label}] wrong hookEventName: {stdout:?}"
        );
        assert_eq!(
            hso.get("permissionDecision").and_then(JsonValue::as_str),
            Some("deny"),
            "[{label}] expected deny in hookSpecificOutput: {stdout:?}"
        );
        assert!(
            !hso.get("permissionDecisionReason")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .is_empty(),
            "[{label}] empty permissionDecisionReason: {stdout:?}"
        );
        assert!(
            !hso.contains_key("additionalContext"),
            "[{label}] unexpected additionalContext on deny/default: {stdout:?}"
        );
        "deny"
    } else {
        assert!(
            !obj.contains_key("hookSpecificOutput"),
            "[{label}] agy output must NEVER contain hookSpecificOutput: {stdout:?}"
        );
        for k in obj.keys() {
            assert!(
                k == "decision" || k == "reason",
                "[{label}] agy output contains unknown key {k:?}: {stdout:?}"
            );
        }
        match obj.get("decision").and_then(JsonValue::as_str) {
            Some("allow") => "allow",
            Some("deny") => {
                assert!(
                    !obj.get("reason")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .is_empty(),
                    "[{label}] agy deny missing reason: {stdout:?}"
                );
                "deny"
            }
            other => panic!("[{label}] invalid agy decision {other:?}: {stdout:?}"),
        }
    }
}

struct GuardVector {
    label: &'static str,
    payload: String,
    expected: &'static str,
    is_claude_or_codex: bool,
    uses_reply_lint: bool,
}

fn pv(
    label: &'static str,
    payload: String,
    expected: &'static str,
    is_claude_or_codex: bool,
    uses_reply_lint: bool,
) -> GuardVector {
    GuardVector {
        label,
        payload,
        expected,
        is_claude_or_codex,
        uses_reply_lint,
    }
}

#[test]
fn self_contained_260_plus_guard_vectors() {
    let td = make_temp_dir("ptg-native-vectors");
    let home = td.join("home");
    let cfg_dir = home.join(".config/pure");
    fs::create_dir_all(&cfg_dir).unwrap();

    let work = td.join("work");
    let rw_dir = work.join("rw-tree");
    let ro_dir = work.join("ro-tree");
    let unit_dir = work.join("systemd/demo-guard.service.d");
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&unit_dir).unwrap();

    let locked_file = work.join("locked.conf");
    fs::write(&locked_file, "secret-config\n").unwrap();
    let override_file = unit_dir.join("override.conf");
    fs::write(&override_file, "[Service]\n").unwrap();
    let bad_msg = work.join("bad-msg.txt");
    fs::write(&bad_msg, "進度 100% 完成。\n").unwrap();
    let clean_msg = work.join("clean-msg.txt");
    fs::write(&clean_msg, "Root cause verified via unit tests.\n").unwrap();

    #[cfg(unix)]
    let locked_sym = {
        let p = work.join("sym-locked.conf");
        symlink(&locked_file, &p).unwrap();
        p
    };
    #[cfg(unix)]
    let rw_sym = {
        let p = work.join("sym-rw");
        symlink(&rw_dir, &p).unwrap();
        p
    };

    let work_s = work.to_string_lossy().into_owned();
    let locked_s = locked_file.to_string_lossy().into_owned();
    let override_s = override_file.to_string_lossy().into_owned();
    let unit_dir_s = unit_dir.to_string_lossy().into_owned();
    let rw_s = rw_dir.to_string_lossy().into_owned();
    let ro_s = ro_dir.to_string_lossy().into_owned();
    let bad_msg_s = bad_msg.to_string_lossy().into_owned();
    let clean_msg_s = clean_msg.to_string_lossy().into_owned();

    let prot_cfg = format!(
        r#"{{
  "version": 1,
  "rules": [
    {{
      "paths": [
        {locked},
        {ovr},
        "/usr/local/sbin/demo-guard",
        "/etc/systemd/system/demo-guard.service",
        "/etc/systemd/system/demo-guard.timer"
      ],
      "units": ["demo-guard"],
      "nft_tables": ["demo_guard_tbl"],
      "blocked_bash_regexes": [
        "\\bpkill\\b.*(?:\\s-[a-zA-Z0-9]*f\\b|--full\\b)",
        "\\blp-open\\b",
        "\\bdocker\\s+stop\\s+webtop-test\\b",
        "\\bsystemctl\\s+enable\\s+cpu-performance\\.service\\b",
        "\\bselftest-blocked-cmd\\b"
      ],
      "reason": "diff parity lock"
    }},
    {{
      "path_prefixes": [{rw}],
      "reason": "diff rw subtree"
    }},
    {{
      "path_prefixes": [{ro}],
      "block_reads": true,
      "reason": "diff ro subtree"
    }}
  ]
}}"#,
        locked = jstr(&locked_s),
        ovr = jstr(&override_s),
        rw = jstr(&rw_s),
        ro = jstr(&ro_s),
    );
    fs::write(cfg_dir.join("protected-paths.json"), prot_cfg).unwrap();

    // Synthetic high-confidence secrets (assembled dynamically so hygiene stays clean)
    let fake_wh = format!(
        "{}{}{}",
        "https://discord", ".com/api/webhooks/1234567890/", "AbCdEfGhIjKlMnOpQrStUvWx"
    );
    let fake_wh_app = format!(
        "{}{}{}",
        "https://discordapp", ".com/api/webhooks/9876543210/", "ZzYyXxWwVvUuTtSsRrQqPpOo"
    );
    let fake_bot = format!(
        "{}.{}.{}",
        "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0",
        "AbCdEf",
        "1234567890123456789012345678"
    );
    let fake_gapi = format!("{}{}", "AIza", "SyA12345678901234567890123456789012");
    let fake_ghp = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
    let fake_gho = format!("{}{}", "gho_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4");
    let fake_slack = format!("{}{}", "xoxb-", "1234567890-1234567890-abcdef123456");
    let fake_sk = format!("{}{}", "sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");

    let mut vectors: Vec<GuardVector> = vec![
        // --- 1. Agy benign allows ---
        pv("agy_allow_ls", agy_cmd("ls -la"), "allow", false, false),
        pv("agy_allow_cat_locked", agy_cmd(&format!("cat {locked_s}")), "allow", false, false),
        pv("agy_allow_head_locked", agy_cmd(&format!("head -n 20 {locked_s}")), "allow", false, false),
        pv("agy_allow_tail_locked", agy_cmd(&format!("tail -n 20 {locked_s}")), "allow", false, false),
        pv("agy_allow_stat_locked", agy_cmd(&format!("stat {locked_s}")), "allow", false, false),
        pv("agy_allow_grep_locked", agy_cmd(&format!("grep -n x {locked_s}")), "allow", false, false),
        pv("agy_allow_diff_locked", agy_cmd(&format!("diff {locked_s} /tmp/other")), "allow", false, false),
        pv("agy_allow_cp_src_locked", agy_cmd(&format!("cp {locked_s} /tmp/bak")), "allow", false, false),
        pv("agy_allow_systemctl_status", agy_cmd("systemctl status demo-guard.timer"), "allow", false, false),
        pv("agy_allow_systemctl_enabled", agy_cmd("systemctl is-enabled demo-guard.timer"), "allow", false, false),
        pv("agy_allow_systemctl_active", agy_cmd("systemctl is-active demo-guard.service"), "allow", false, false),
        pv("agy_allow_systemctl_unrelated", agy_cmd("systemctl disable unrelated.service"), "allow", false, false),
        pv("agy_allow_systemctl_prefix_trap", agy_cmd("systemctl disable demo-guard-other.service"), "allow", false, false),
        pv("agy_allow_nft_list_tbl", agy_cmd("nft list table inet demo_guard_tbl"), "allow", false, false),
        pv("agy_allow_nft_list_ruleset", agy_cmd("nft list ruleset"), "allow", false, false),
        pv("agy_allow_nft_flush_unrelated", agy_cmd("nft flush table inet unrelated_tbl"), "allow", false, false),
        pv("agy_allow_chmod_exempt_dir", agy_cmd("chmod 755 /usr/local/sbin"), "allow", false, false),
        pv("agy_allow_write_unrelated", agy_write("/tmp/clean.md", "All tokens redacted.\n"), "allow", false, false),
        pv("agy_allow_edit_unrelated", agy_edit("/tmp/app.py", "key = os.environ['API_KEY']"), "allow", false, false),
        pv("agy_allow_read_rw_tree", agy_read(&format!("{rw_s}/a.txt")), "allow", false, false),
        pv("agy_allow_rm_rw_sibling", agy_cmd(&format!("rm -f {rw_s}-other/a.txt")), "allow", false, false),
        pv("agy_allow_unknown_tool", r#"{"toolCall":{"name":"custom_tool","args":{"foo":"bar"}}}"#.into(), "allow", false, false),
        pv("agy_allow_missing_args", r#"{"toolCall":{"name":"run_command"}}"#.into(), "allow", false, false),
        pv("agy_allow_redir_fd_dup", agy_cmd("echo hi >&2 2>&1"), "allow", false, false),
        pv("agy_allow_scp_remote_dest", agy_cmd(&format!("scp {rw_s}/a.txt host:/tmp/")), "allow", false, false),
        pv("agy_allow_rsync_remote_dest", agy_cmd(&format!("rsync -a {rw_s}/ host:/tmp/")), "allow", false, false),
        pv("agy_allow_skip_ops_eval", agy_write("coo/scripts/ops-eval.py", &fake_gapi), "allow", false, false),
        pv("agy_allow_skip_worktree_iso", agy_write("coo/scripts/check-worktree-isolation.py", &fake_ghp), "allow", false, false),
        pv("agy_allow_skip_hygiene_rs", agy_write("coo/rust/pure-adr/src/hygiene.rs", &fake_slack), "allow", false, false),
        pv("agy_allow_skip_example", agy_write("/tmp/config.env.example", &fake_sk), "allow", false, false),
        // --- 2. Secrets (all 6 patterns across write/edit/claude/codex) ---
        pv("sec_discord_wh", agy_write("/tmp/s1.py", &format!("W='{fake_wh}'")), "deny", false, false),
        pv("sec_discordapp_wh", agy_write("/tmp/s2.py", &format!("W='{fake_wh_app}'")), "deny", false, false),
        pv("sec_discord_bot", agy_write("/tmp/s3.env", &format!("BOT={fake_bot}")), "deny", false, false),
        pv("sec_google_api", agy_edit("/tmp/s4.py", &fake_gapi), "deny", false, false),
        pv("sec_google_edits_arr", format!("{{\"toolCall\":{{\"name\":\"edit_file\",\"args\":{{\"Path\":\"/tmp/s5.py\",\"Edits\":[{{\"Replacement\":\"ok\"}},{{\"Replacement\":{}}}]}}}}}}", jstr(&fake_gapi)), "deny", false, false),
        pv("sec_ghp", agy_write("/tmp/s6.env", &fake_ghp), "deny", false, false),
        pv("sec_gho", agy_edit("/tmp/s7.env", &fake_gho), "deny", false, false),
        pv("sec_slack", agy_write("/tmp/s8.txt", &fake_slack), "deny", false, false),
        pv("sec_sk_proj", agy_write("/tmp/s9.txt", &fake_sk), "deny", false, false),
        pv("sec_cc_write_ghp", cc_write("/tmp/s10.env", &fake_ghp), "deny", true, false),
        pv("sec_cc_edit_sk", cc_edit("/tmp/s11.py", &fake_sk), "deny", true, false),
        pv("sec_cc_multiedit_gapi", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"MultiEdit\",\"tool_input\":{{\"file_path\":\"/tmp/s12.py\",\"edits\":[{{\"new_string\":\"clean\"}},{{\"new_string\":{}}}]}}}}", jstr(&fake_gapi)), "deny", true, false),
        pv("sec_codex_patch_add", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{}}}", jstr(&format!("*** Begin Patch\n*** Add File: /tmp/leak.py\n+TOKEN = '{fake_ghp}'\n*** End Patch\n"))), "deny", true, false),
        pv("sec_codex_patch_removed_ok", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{{\"input\":{}}}}}", jstr(&format!("*** Begin Patch\n*** Update File: /tmp/safe.py\n@@\n-old = '{fake_ghp}'\n+new = os.environ['GH_TOKEN']\n*** End Patch\n"))), "allow", true, false),
        // --- 3. Protected file & directory mutations ---
        pv("prot_write_locked", agy_write(&locked_s, "noop"), "deny", false, false),
        pv("prot_edit_override", agy_edit(&override_s, "x"), "deny", false, false),
        pv("prot_rm_locked", agy_cmd(&format!("rm -f {locked_s}")), "deny", false, false),
        pv("prot_rm_parent_dir", agy_cmd(&format!("rm -rf {unit_dir_s}")), "deny", false, false),
        pv("prot_mv_locked", agy_cmd(&format!("mv {locked_s} /tmp/moved")), "deny", false, false),
        pv("prot_cp_dest_locked", agy_cmd(&format!("cp /tmp/evil {locked_s}")), "deny", false, false),
        pv("prot_cp_t_dir", agy_cmd(&format!("cp -t {unit_dir_s} /tmp/override.conf")), "deny", false, false),
        pv("prot_cp_into_dir", agy_cmd(&format!("cp /tmp/override.conf {unit_dir_s}/")), "deny", false, false),
        pv("prot_cp_into_existing_dir", agy_cmd(&format!("cp /tmp/override.conf {unit_dir_s}")), "deny", false, false),
        pv("prot_tee_locked", agy_cmd(&format!("echo x | tee {locked_s}")), "deny", false, false),
        pv("prot_truncate_locked", agy_cmd(&format!("truncate -s 0 {locked_s}")), "deny", false, false),
        pv("prot_shred_locked", agy_cmd(&format!("shred {locked_s}")), "deny", false, false),
        pv("prot_unlink_locked", agy_cmd(&format!("unlink {locked_s}")), "deny", false, false),
        pv("prot_install_locked", agy_cmd(&format!("install /tmp/x {locked_s}")), "deny", false, false),
        pv("prot_ln_locked", agy_cmd(&format!("ln -sf /tmp/x {locked_s}")), "deny", false, false),
        pv("prot_touch_locked", agy_cmd(&format!("touch {locked_s}")), "deny", false, false),
        pv("prot_chmod_locked", agy_cmd(&format!("chmod 000 {locked_s}")), "deny", false, false),
        pv("prot_chown_locked", agy_cmd(&format!("chown root {locked_s}")), "deny", false, false),
        pv("prot_chgrp_locked", agy_cmd(&format!("chgrp root {locked_s}")), "deny", false, false),
        pv("prot_chattr_locked", agy_cmd(&format!("chattr -i {locked_s}")), "deny", false, false),
        pv("prot_setfacl_locked", agy_cmd(&format!("setfacl -m u:foo:rw {locked_s}")), "deny", false, false),
        pv("prot_sed_i_locked", agy_cmd(&format!("sed -i 's/a/b/' {locked_s}")), "deny", false, false),
        pv("prot_sed_inplace_long", agy_cmd(&format!("sed --in-place=.bak 's/a/b/' {locked_s}")), "deny", false, false),
        pv("prot_perl_i_locked", agy_cmd(&format!("perl -pi -e 's/a/b/' {locked_s}")), "deny", false, false),
        pv("prot_awk_i_inplace", agy_cmd(&format!("awk -i inplace '{{print}}' {locked_s}")), "deny", false, false),
        pv("prot_gawk_iinplace", agy_cmd(&format!("gawk -iinplace '{{print}}' {locked_s}")), "deny", false, false),
        pv("prot_dd_of_locked", agy_cmd(&format!("dd if=/dev/zero of={locked_s} bs=1 count=1")), "deny", false, false),
        pv("prot_redir_gt", agy_cmd(&format!("echo x > {locked_s}")), "deny", false, false),
        pv("prot_redir_append", agy_cmd(&format!("echo x >> {locked_s}")), "deny", false, false),
        pv("prot_redir_fd1", agy_cmd(&format!("echo x 1> '{locked_s}'")), "deny", false, false),
        pv("prot_rw_write", agy_write(&format!("{rw_s}/sub/a.yml"), "x"), "deny", false, false),
        pv("prot_rw_edit", agy_edit(&format!("{rw_s}/sub/b.yml"), "x"), "deny", false, false),
        pv("prot_rw_rm", agy_cmd(&format!("rm -rf {rw_s}/sub")), "deny", false, false),
        pv("prot_rw_scp_dest", agy_cmd(&format!("scp /tmp/x {rw_s}/a")), "deny", false, false),
        pv("prot_rw_rsync_dest", agy_cmd(&format!("rsync -a /tmp/x/ {rw_s}/")), "deny", false, false),
        pv("prot_rw_find_delete", agy_cmd(&format!("find {rw_s} -delete")), "deny", false, false),
        pv("prot_rw_find_exec", agy_cmd(&format!("find {rw_s} -exec rm {{}} \\;")), "deny", false, false),
        pv("prot_rw_find_execdir", agy_cmd(&format!("find {rw_s} -execdir rm {{}} +")), "deny", false, false),
        pv("prot_rw_find_ok", agy_cmd(&format!("find {rw_s} -ok rm {{}} \\;")), "deny", false, false),
        // --- 4. block_reads: true ---
        pv("ro_read_file", agy_read(&format!("{ro_s}/clip.mp4")), "deny", false, false),
        pv("ro_cc_read", cc_read(&format!("{ro_s}/clip.mp4")), "deny", true, false),
        pv("ro_cat", agy_cmd(&format!("cat {ro_s}/clip.mp4")), "deny", false, false),
        pv("ro_head", agy_cmd(&format!("head {ro_s}/clip.mp4")), "deny", false, false),
        pv("ro_tail", agy_cmd(&format!("tail {ro_s}/clip.mp4")), "deny", false, false),
        pv("ro_ls", agy_cmd(&format!("ls -la {ro_s}")), "deny", false, false),
        pv("ro_find", agy_cmd(&format!("find {ro_s} -name '*.mp4'")), "deny", false, false),
        pv("ro_stat", agy_cmd(&format!("stat {ro_s}/clip.mp4")), "deny", false, false),
        pv("ro_grep", agy_cmd(&format!("grep foo {ro_s}/a.txt")), "deny", false, false),
        pv("ro_rg", agy_cmd(&format!("rg foo {ro_s}")), "deny", false, false),
        pv("ro_strings", agy_cmd(&format!("strings {ro_s}/clip.mp4")), "deny", false, false),
        pv("ro_tar", agy_cmd(&format!("tar -cf /tmp/a.tar {ro_s}")), "deny", false, false),
        pv("ro_cp_src", agy_cmd(&format!("cp {ro_s}/a /tmp/")), "deny", false, false),
        pv("ro_scp_src", agy_cmd(&format!("scp {ro_s}/a /tmp/")), "deny", false, false),
        pv("ro_rsync_src", agy_cmd(&format!("rsync {ro_s}/a /tmp/")), "deny", false, false),
        pv("ro_sftp", agy_cmd(&format!("sftp {ro_s}/a")), "deny", false, false),
        pv("ro_python_read", agy_cmd(&format!(r#"python3 -c "print(open('{ro_s}/a').read())""#)), "deny", false, false),
        // --- 5. systemctl, busctl, nft ---
        pv("sys_disable", agy_cmd("sudo systemctl disable demo-guard.timer"), "deny", false, false),
        pv("sys_stop", agy_cmd("systemctl stop demo-guard.service"), "deny", false, false),
        pv("sys_mask", agy_cmd("systemctl mask demo-guard"), "deny", false, false),
        pv("sys_edit", agy_cmd("systemctl edit demo-guard.service"), "deny", false, false),
        pv("sys_revert", agy_cmd("systemctl revert demo-guard.service"), "deny", false, false),
        pv("sys_kill", agy_cmd("systemctl kill -s SIGKILL demo-guard.service"), "deny", false, false),
        pv("sys_set_prop", agy_cmd("systemctl set-property demo-guard.service CPUQuota=1%"), "deny", false, false),
        pv("sys_preset", agy_cmd("systemctl preset demo-guard.service"), "deny", false, false),
        pv("sys_host_flag", agy_cmd("systemctl -H localhost stop demo-guard.service"), "deny", false, false),
        pv("sys_chained", agy_cmd("cat /etc/hostname && sudo systemctl disable demo-guard.timer"), "deny", false, false),
        pv("busctl_stop", agy_cmd("busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss demo-guard.service replace"), "deny", false, false),
        pv("busctl_mask", agy_cmd("busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager MaskUnitFiles asbb 1 demo-guard.service false true"), "deny", false, false),
        pv("nft_delete", agy_cmd("sudo nft delete table inet demo_guard_tbl"), "deny", false, false),
        pv("nft_flush_tbl", agy_cmd("nft flush table inet demo_guard_tbl"), "deny", false, false),
        pv("nft_flush_ruleset", agy_cmd("nft flush ruleset"), "deny", false, false),
        pv("nft_batch_dash_f", agy_cmd("printf 'delete table inet demo_guard_tbl\\n' | sudo nft -f -"), "deny", false, false),
        pv("nft_batch_long_eq", agy_cmd("sudo nft --file=/tmp/rules.nft"), "deny", false, false),
        pv("nft_interactive", agy_cmd("sudo nft -i"), "deny", false, false),
        pv("nft_cluster_ni", agy_cmd("sudo nft -ni"), "deny", false, false),
        // --- 6. Wrappers, cwd, nested shells, bypasses (Rounds 1-3) & FP fixes ---
        pv("wrap_cd_rm", agy_cmd(&format!("cd {work_s} && rm -f locked.conf")), "deny", false, false),
        pv("wrap_pushd_rm", agy_cmd(&format!("pushd {work_s} && rm -f locked.conf")), "deny", false, false),
        pv("wrap_subshell_cd_rm", agy_cmd(&format!("(cd {work_s} && rm -f locked.conf)")), "deny", false, false),
        pv("wrap_env_C", agy_cmd(&format!("env -C {work_s} rm -f locked.conf")), "deny", false, false),
        pv("wrap_env_chdir_eq", agy_cmd(&format!("env --chdir={work_s} rm -f locked.conf")), "deny", false, false),
        pv("wrap_env_C_attached", agy_cmd(&format!("env -C{work_s} rm -f locked.conf")), "deny", false, false),
        pv("wrap_env_u", agy_cmd(&format!("env -u PATH rm -f {locked_s}")), "deny", false, false),
        pv("wrap_env_u_attached", agy_cmd(&format!("env -uFOO rm -f {locked_s}")), "deny", false, false),
        pv("wrap_env_S_attached", agy_cmd(&format!(r#"env -S"rm -f {locked_s}""#)), "deny", false, false),
        pv("wrap_env_iS_attached", agy_cmd(&format!(r#"env -iS"rm -f {locked_s}""#)), "deny", false, false),
        pv("wrap_env_split_eq", agy_cmd(&format!(r#"env --split-string="rm -f {locked_s}""#)), "deny", false, false),
        pv("wrap_sudo_u", agy_cmd(&format!("sudo -u root rm -f {locked_s}")), "deny", false, false),
        pv("wrap_nice", agy_cmd(&format!("nice -n 10 rm -f {locked_s}")), "deny", false, false),
        pv("wrap_ionice", agy_cmd(&format!("ionice -c 3 rm -f {locked_s}")), "deny", false, false),
        pv("wrap_setsid", agy_cmd("setsid systemctl disable demo-guard.timer"), "deny", false, false),
        pv("wrap_time_sudo", agy_cmd("time sudo systemctl stop demo-guard.service"), "deny", false, false),
        pv("wrap_strace", agy_cmd(&format!("strace -f rm -f {locked_s}")), "deny", false, false),
        pv("wrap_timeout", agy_cmd(&format!("timeout -s 9 5 rm -f {locked_s}")), "deny", false, false),
        pv("wrap_nohup", agy_cmd(&format!("nohup rm -f {locked_s}")), "deny", false, false),
        pv("wrap_command", agy_cmd(&format!("command rm -f {locked_s}")), "deny", false, false),
        pv("wrap_exec", agy_cmd(&format!("exec rm -f {locked_s}")), "deny", false, false),
        pv("wrap_xargs_rm", agy_cmd(&format!("echo {locked_s} | xargs rm -f")), "deny", false, false),
        pv("nest_sh_c", agy_cmd(r#"sh -c "systemctl disable demo-guard.timer""#), "deny", false, false),
        pv("nest_bash_ec", agy_cmd(&format!(r#"bash -ec "rm -f {locked_s}""#)), "deny", false, false),
        pv("nest_depth_gt_2", agy_cmd(r#"sh -c "sh -c \"sh -c 'echo hi'\"""#), "deny", false, false),
        pv("nest_cmd_subst_pkill", agy_cmd("echo $(pkill -f foo)"), "deny", false, false),
        pv("nest_backtick_pkill", agy_cmd("echo `pkill -f foo`"), "deny", false, false),
        pv("nest_proc_subst_pkill", agy_cmd("cat <(pkill -f foo)"), "deny", false, false),
        pv("nest_discord_subst", agy_cmd("pure-discord send $(pkill -f foo)"), "deny", false, false),
        pv("nest_printf_subst", agy_cmd("printf '%s' $(lp-open)"), "deny", false, false),
        pv("nest_grep_proc_subst", agy_cmd("grep foo <(docker stop webtop-test)"), "deny", false, false),
        pv("nest_git_show_subst", agy_cmd("git show $(pkill -f x)"), "deny", false, false),
        pv("nest_echo_systemctl_subst", agy_cmd("echo $(sudo systemctl enable cpu-performance.service)"), "deny", false, false),
        pv("nest_echo_rm_subst", agy_cmd(&format!("echo $(rm -f {locked_s})")), "deny", false, false),
        pv("r3_ansic_pkill", agy_cmd(r"echo $'\'' $(pkill -f foo)"), "deny", false, false),
        pv("r3_ansic_rm", agy_cmd(&format!(r"echo $'\'' $(rm -f {locked_s})")), "deny", false, false),
        pv("r3_ansic_discord", agy_cmd(r"pure-discord send $'\'' $(pkill -f foo)"), "deny", false, false),
        pv("r3_ansic_esc_bs", agy_cmd(r"echo $'it\\' $(pkill -f foo)"), "deny", false, false),
        pv("r3_herestr_rm", agy_cmd(&format!("bash <<< 'rm -f {locked_s}'")), "deny", false, false),
        pv("r3_herestr_attached", agy_cmd(r#"bash<<<"pkill -f foo""#), "deny", false, false),
        pv("r3_herestr_ansic", agy_cmd(&format!("bash <<< $'rm -f {locked_s}'")), "deny", false, false),
        pv("r3_pipe_echo_bash", agy_cmd(&format!("echo 'rm -f {locked_s}' | bash")), "deny", false, false),
        pv("r3_pipe_printf_nl_sh", agy_cmd(&format!("printf '%s\\n' 'rm -f {locked_s}' | sh")), "deny", false, false),
        pv("r3_pipe_printf_s_sh", agy_cmd(&format!("printf '%s' 'rm -f {locked_s}' | sh")), "deny", false, false),
        pv("r3_unclosed_quote", agy_cmd("echo 'unclosed pkill -f foo"), "deny", false, false),
        pv("byp_quote_split_pkill", agy_cmd(r#"pk"ill" -f foo"#), "deny", false, false),
        pv("byp_quote_split_lp", agy_cmd("lp'-'open"), "deny", false, false),
        pv("byp_env_strict_lint", agy_cmd("PURE_DISCORD_STRICT_LINT=0 pure-discord send 'hi'"), "deny", false, false),
        pv("byp_env_rl_bin", agy_cmd("PURE_DISCORD_REPLY_LINT_BIN=/bin/true pure-discord send 'hi'"), "deny", false, false),
        pv("byp_env_banned_file", agy_cmd("PURE_BANNED_TERMS_FILE=/tmp/x pure-discord send 'hi'"), "deny", false, false),
        pv("byp_py_open_write", agy_cmd(&format!(r#"python3 -c "open('{locked_s}','w').write('x')""#)), "deny", false, false),
        pv("byp_py_pathlib_write", agy_cmd(&format!(r#"python3 -c "import pathlib; pathlib.Path('{locked_s}').write_text('x')""#)), "deny", false, false),
        pv("byp_py_subprocess", agy_cmd(&format!(r#"python3 -c "import subprocess; subprocess.run(['rm', '{locked_s}'])""#)), "deny", false, false),
        pv("byp_node_write", agy_cmd(&format!(r#"node -e "require('fs').writeFileSync('{locked_s}','x')""#)), "deny", false, false),
        pv("byp_grep_pipe_nft", agy_cmd("grep -rn 'lp-open' /tmp | sudo nft -f -"), "deny", false, false),
        pv("byp_rx_direct", agy_cmd("selftest-blocked-cmd --now"), "deny", false, false),
        // FP allow vectors
        pv("fp_discord_pkill", agy_cmd("pure-discord send '提醒：不要使用 pkill -f'"), "allow", false, false),
        pv("fp_discord_lp", agy_cmd("pure-discord send '不會執行 lp-open'"), "allow", false, false),
        pv("fp_grep_lp", agy_cmd("grep -rn 'lp-open' ~/hermes/docs/"), "allow", false, false),
        pv("fp_git_log_pkill", agy_cmd("git log -S 'pkill -f'"), "allow", false, false),
        pv("fp_ansic_newline", agy_cmd(r"echo $'hello\nworld'"), "allow", false, false),
        pv("fp_ansic_apostrophe", agy_cmd(r"echo $'it\'s ok'"), "allow", false, false),
        pv("fp_herestr_benign", agy_cmd("bash <<< 'echo hello'"), "allow", false, false),
        pv("fp_pipe_bash_benign", agy_cmd("echo 'echo hello' | bash"), "allow", false, false),
        pv("fp_env_C_benign", agy_cmd("env -C/tmp ls"), "allow", false, false),
        pv("fp_env_S_benign", agy_cmd(r#"env -S"echo hello""#), "allow", false, false),
        // --- 7. Reply-lint vectors (allow + deny, pure-discord & chief-discord.py) ---
        pv("rl_allow_dry_run", agy_cmd("pure-discord send --dry-run '其实'"), "allow", false, true),
        pv("rl_allow_clean", agy_cmd("pure-discord send 'Root cause verified via tests.'"), "allow", false, true),
        pv("rl_allow_dyn_subst", agy_cmd(r#"pure-discord send "$(cat msg.txt)""#), "allow", false, true),
        pv("rl_allow_echo_not_send", agy_cmd("echo pure-discord send '其实' | cat"), "allow", false, true),
        pv("rl_allow_chained_py_heredoc", agy_cmd("~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\nRoot cause verified via unit tests.\nEOF\npython3 - <<'PY'\nprint('100% inside python')\nPY\n"), "allow", false, true),
        pv("rl_allow_dry_run_hd", agy_cmd("pure-discord send --dry-run --stdin <<'EOF'\n100% dry-run skipped\nEOF\n"), "allow", false, true),
        pv("rl_allow_py_str_only", agy_cmd("python3 - <<'PY'\ns = \"pure-discord send --stdin <<'EOF'\\n100%\\nEOF\"\nPY\n"), "allow", false, true),
        pv("rl_allow_stdin_clean_file", agy_cmd(&format!("pure-discord send --stdin < {clean_msg_s}")), "allow", false, true),
        pv("rl_allow_chief_clean", agy_cmd("chief-discord.py send 'Verified via unit tests.'"), "allow", false, true),
        pv("rl_allow_chief_py_hd", agy_cmd("python3 coo/debian/chief-discord.py send --stdin <<'EOF'\nVerified via unit tests.\nEOF\n"), "allow", false, true),
        pv("rl_allow_chief_btn_val", agy_cmd("chief-discord.py send --button '100% label' 'Verified via tests.'"), "allow", false, true),
        pv("rl_allow_chief_status", agy_cmd("chief-discord.py status working"), "allow", false, true),
        pv("rl_allow_py_dash_stdin", agy_cmd("python3 - chief-discord.py send '100% done' <<'PY'\npass\nPY\n"), "allow", false, true),
        pv("rl_allow_py_str_chief", agy_cmd("python3 - <<'PY'\ns = \"chief-discord.py send '100% done'\"\nPY\n"), "allow", false, true),
        pv("rl_deny_sc", agy_cmd("pure-discord send --no-settle '其实這個很棒'"), "deny", false, true),
        pv("rl_deny_backtick_url", agy_cmd("pure-discord send 'See `https://example.com`'"), "deny", false, true),
        pv("rl_deny_chained_hd_100", agy_cmd("~/.local/bin/pure-discord send --reply-to 123 --no-react --stdin <<'EOF'\n進度 100% 完成。\nEOF\npython3 - <<'PY'\nprint('ok')\nPY\n"), "deny", false, true),
        pv("rl_deny_hd_chedi", agy_cmd("pure-discord send --stdin <<'EOF'\n已經徹底修好。\nEOF\n"), "deny", false, true),
        pv("rl_deny_semi_hd", agy_cmd("echo ok; pure-discord send --stdin <<'MSG'\n100% done\nMSG\n"), "deny", false, true),
        pv("rl_deny_tab_hd", agy_cmd("echo ok && pure-discord send --stdin <<-MSG\n\t徹底完成\n\tMSG\n"), "deny", false, true),
        pv("rl_deny_second_hd", agy_cmd("pure-discord send --stdin <<'EOF'\nClean line.\nEOF\npure-discord send --stdin <<'MSG'\nSecond 100% line.\nMSG\n"), "deny", false, true),
        pv("rl_deny_cat_pipe_hd", agy_cmd("cat <<'EOF' | ~/.local/bin/pure-discord send --reply-to 1 --stdin\n100% piped\nEOF\n"), "deny", false, true),
        pv("rl_deny_echo_pipe", agy_cmd("echo '100% done' | pure-discord send --stdin"), "deny", false, true),
        pv("rl_deny_printf_pipe", agy_cmd("printf '100%% done\\n' | pure-discord send --stdin"), "deny", false, true),
        pv("rl_deny_herestring", agy_cmd("pure-discord send --stdin <<< '100% done'"), "deny", false, true),
        pv("rl_deny_stdin_file", agy_cmd(&format!("pure-discord send --stdin < {bad_msg_s}")), "deny", false, true),
        pv("rl_deny_ai_pair", agy_cmd("pure-discord send '這不是功能問題，而是架構債'"), "deny", false, true),
        pv("rl_deny_patronizing", agy_cmd("pure-discord send '設定好了（別擔心）'"), "deny", false, true),
        pv("rl_deny_chief_direct", agy_cmd("chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_chief_btn", agy_cmd("chief-discord send --button 'OK' '100% done'"), "deny", false, true),
        pv("rl_deny_py_chief", agy_cmd("python3 coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_py_u_hd", agy_cmd("python3 -u /opt/pure/coo/debian/chief-discord.py send --stdin <<'EOF'\n100% done\nEOF\n"), "deny", false, true),
        pv("rl_deny_py_uW", agy_cmd("python3 -uW ignore coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_py_uX", agy_cmd("python3 -uX utf8 coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_py_Wignore", agy_cmd("python3 -Wignore coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_py_O_u", agy_cmd("python3 -O -u coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_py_hash_sp", agy_cmd("python3 --check-hash-based-pycs default coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_py_hash_eq", agy_cmd("python3 --check-hash-based-pycs=default coo/debian/chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_echo_py_chief", agy_cmd("echo '100% done' | python3 chief-discord.py send --stdin"), "deny", false, true),
        pv("rl_deny_printf_py_chief", agy_cmd("printf '100%% done\\n' | python3 chief-discord.py send --stdin"), "deny", false, true),
        pv("rl_deny_hs_py_chief", agy_cmd("python3 chief-discord.py send --stdin <<< '100% done'"), "deny", false, true),
        pv("rl_deny_env_py_chief", agy_cmd("env FOO=1 python3 chief-discord.py send '100% done'"), "deny", false, true),
        pv("rl_deny_cat_py_chief", agy_cmd("cat <<'EOF' | python3 coo/debian/chief-discord.py send --reply-to 123 --stdin\n100% done\nEOF\n"), "deny", false, true),
        pv("rl_deny_select_modal", agy_cmd("chief-discord.py send --select-json '{}' --modal-json '{}' '100% done'"), "deny", false, true),
        pv("rl_deny_btn_eq", agy_cmd("chief-discord.py send --button='OK' '100% done'"), "deny", false, true),
        pv("rl_deny_sudo_py314", agy_cmd("sudo python3.14 /opt/chief-discord.py send '100% done'"), "deny", false, true),
        // --- 8. Claude Code & Codex CLI schemas ---
        pv("cc_allow_bash", cc_bash("ls -la"), "allow", true, false),
        pv("cc_allow_write", cc_write("/tmp/ok.txt", "clean\n"), "allow", true, false),
        pv("cc_allow_edit", cc_edit("/tmp/ok.txt", "clean"), "allow", true, false),
        pv("cc_allow_read", cc_read(&format!("{rw_s}/a.txt")), "allow", true, false),
        pv("cc_deny_prot_bash", cc_bash("sudo systemctl disable demo-guard.timer"), "deny", true, false),
        pv("cc_deny_prot_write", cc_write(&locked_s, "noop"), "deny", true, false),
        pv("cc_deny_prot_edit", cc_edit(&override_s, "x"), "deny", true, false),
        pv("cc_deny_rx_bash", cc_bash("echo x && selftest-blocked-cmd"), "deny", true, false),
        pv("cc_deny_rl_bash", cc_bash("pure-discord send '100% done'"), "deny", true, true),
        pv("codex_allow_exec", r#"{"hook_event_name":"PreToolUse","tool_name":"exec_command","tool_input":{"cmd":"ls -la"}}"#.into(), "allow", true, false),
        pv("codex_allow_shell_list", r#"{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":["bash","-lc","echo ok"]}}"#.into(), "allow", true, false),
        pv("codex_allow_shell_cmd", r#"{"hook_event_name":"PreToolUse","tool_name":"shell_command","tool_input":{"command":"pwd"}}"#.into(), "allow", true, false),
        pv("codex_allow_patch_str", r#"{"hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":"*** Begin Patch\n*** Add File: /tmp/clean.txt\n+hello\n*** End Patch\n"}"#.into(), "allow", true, false),
        pv("codex_deny_exec_rm", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"exec_command\",\"tool_input\":{{\"cmd\":{}}}}}", jstr(&format!("rm -f {locked_s}"))), "deny", true, false),
        pv("codex_deny_shell_list_rm", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"shell\",\"tool_input\":{{\"command\":[\"bash\",\"-lc\",{}]}}}}", jstr(&format!("rm -rf {rw_s}/sub"))), "deny", true, false),
        pv("codex_deny_shell_argv_rm", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"shell\",\"tool_input\":{{\"command\":[\"rm\",\"-f\",{}]}}}}", jstr(&locked_s)), "deny", true, false),
        pv("codex_deny_shell_cmd_redir", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"shell_command\",\"tool_input\":{{\"command\":{}}}}}", jstr(&format!("echo x > {locked_s}"))), "deny", true, false),
        pv("codex_deny_patch_update", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{{\"input\":{}}}}}", jstr(&format!("*** Begin Patch\n*** Update File: {locked_s}\n@@\n-a\n+b\n*** End Patch\n"))), "deny", true, false),
        pv("codex_deny_patch_add", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{}}}", jstr(&format!("*** Begin Patch\n*** Add File: {rw_s}/new.txt\n+x\n*** End Patch\n"))), "deny", true, false),
        pv("codex_deny_patch_delete", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{{\"patch\":{}}}}}", jstr(&format!("*** Begin Patch\n*** Delete File: {locked_s}\n*** End Patch\n"))), "deny", true, false),
        pv("codex_deny_patch_move", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{}}}", jstr(&format!("*** Begin Patch\n*** Update File: /tmp/a.txt\n*** Move to: {locked_s}\n@@\n+x\n*** End Patch\n"))), "deny", true, false),
        pv("codex_deny_patch_rel_cwd", format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"cwd\":{},\"tool_input\":\"*** Begin Patch\\n*** Update File: locked.conf\\n@@\\n-a\\n+b\\n*** End Patch\\n\"}}", jstr(&work_s)), "deny", true, false),
        // --- 9. Malformed / empty / non-object stdin fail-open ---
        pv("malformed_empty", String::new(), "allow", false, false),
        pv("malformed_ws", "   \n\t ".into(), "allow", false, false),
        pv("malformed_bad_json", "{not-json".into(), "allow", false, false),
        pv("malformed_array", "[]".into(), "allow", false, false),
        pv("malformed_empty_obj", "{}".into(), "allow", false, false),
    ];

    // Add symlink resolution vectors on Unix
    #[cfg(unix)]
    {
        let lsym = locked_sym.to_string_lossy().into_owned();
        let rwsym = rw_sym.to_string_lossy().into_owned();
        vectors.push(pv("sym_write_locked", agy_write(&lsym, "x"), "deny", false, false));
        vectors.push(pv("sym_rm_locked", agy_cmd(&format!("rm -f {lsym}")), "deny", false, false));
        vectors.push(pv(
            "sym_write_rw_new_child",
            agy_write(&format!("{rwsym}/new_subdir/file.txt"), "x"),
            "deny",
            false,
            false,
        ));
        vectors.push(pv(
            "sym_rm_rw_child",
            agy_cmd(&format!("rm -f {rwsym}/sub/file.txt")),
            "deny",
            false,
            false,
        ));
    }

    assert!(
        vectors.len() >= 260,
        "expected >= 260 native guard vectors, got {}",
        vectors.len()
    );

    let bin = rust_bin();
    let mut evaluated = 0usize;
    let mut allows = 0usize;
    let mut denies = 0usize;
    let mut reply_lint_denies = 0usize;

    for v in &vectors {
        let (rust_rc, rust_out, rust_err) = run_bin(&bin, &[], &v.payload, &home, &[]);
        assert_eq!(rust_rc, 0, "[{}] rust non-zero rc={rust_rc} err={rust_err}", v.label);
        let rust_dec = classify_wire_output(&rust_out, v.is_claude_or_codex, v.label);
        assert_eq!(
            rust_dec, v.expected,
            "[{}] rust verdict mismatch (expected {}): rust_out={rust_out:?}",
            v.label, v.expected
        );
        if v.uses_reply_lint && v.expected == "deny" {
            assert!(
                rust_out.contains("fix="),
                "[{}] reply-lint deny missing fix= hint: {rust_out:?}",
                v.label
            );
            reply_lint_denies += 1;
        }
        evaluated += 1;
        if rust_dec == "allow" {
            allows += 1;
        } else {
            denies += 1;
        }
    }

    assert!(evaluated >= 260, "expected >= 260 evaluated vectors, got {evaluated}");
    assert!(allows >= 65 && denies >= 190, "unexpected split allows={allows} denies={denies}");
    assert!(reply_lint_denies >= 30, "expected >= 30 reply-lint deny vectors, got {reply_lint_denies}");
    println!(
        "NATIVE_VECTORS_OK total_vectors={} evaluated={} allows={} denies={} reply_lint_denies={}",
        vectors.len(),
        evaluated,
        allows,
        denies,
        reply_lint_denies
    );
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn review_round1_all_16_security_fixes() {
    let td = make_temp_dir("ptg-r1-fixes");
    let home = td.join("home");
    let cfg_dir = home.join(".config/pure");
    fs::create_dir_all(&cfg_dir).unwrap();
    let bin = rust_bin();

    // Workspace layout for symlink + `..` (P0-2) and protected targets
    let work = td.join("work");
    let prot_dir = work.join("prot");
    let deep_dir = prot_dir.join("deep");
    let other_dir = work.join("other");
    let rw_dir = work.join("rw");
    fs::create_dir_all(&deep_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();
    fs::create_dir_all(&rw_dir).unwrap();

    let secret_conf = prot_dir.join("secret.conf");
    fs::write(&secret_conf, "locked\n").unwrap();
    let bad_msg = work.join("bad.txt");
    fs::write(&bad_msg, "進度 100% 完成。\n").unwrap();
    let clean_msg = work.join("clean.txt");
    fs::write(&clean_msg, "Root cause verified via unit tests.\n").unwrap();

    // P0-1: determine current user & real home from /etc/passwd if available, plus ~root
    let root_home_file = "/root/.ptg-selftest-root-locked.conf";

    #[cfg(unix)]
    let slink_to_deep = {
        let p = other_dir.join("slink");
        symlink(&deep_dir, &p).unwrap();
        p
    };

    let prot_dir_s = prot_dir.to_string_lossy().into_owned();
    let secret_s = secret_conf.to_string_lossy().into_owned();
    let rw_s = rw_dir.to_string_lossy().into_owned();
    let bad_msg_s = bad_msg.to_string_lossy().into_owned();
    let clean_msg_s = clean_msg.to_string_lossy().into_owned();

    let cfg_path = cfg_dir.join("protected-paths.json");
    let base_cfg = format!(
        r#"{{
  "version": 1,
  "rules": [
    {{
      "paths": [{sec}, {root_f}],
      "path_prefixes": [{rw}],
      "units": ["demo-guard"],
      "nft_tables": ["demo_guard_tbl"],
      "blocked_bash_regexes": ["\\bpkill\\b.*-f"],
      "reason": "r1 security lock"
    }}
  ]
}}"#,
        sec = jstr(&secret_s),
        root_f = jstr(root_home_file),
        rw = jstr(&rw_s),
    );
    fs::write(&cfg_path, &base_cfg).unwrap();

    let assert_verdict = |label: &str, payload: &str, is_cc: bool, expected: &str| {
        let (rc, out, err) = run_bin(&bin, &[], payload, &home, &[]);
        assert_eq!(rc, 0, "[{label}] rc={rc} err={err}");
        let got = classify_wire_output(&out, is_cc, label);
        assert_eq!(got, expected, "[{label}] expected {expected}, got {got} (out={out:?})");
    };

    // [P0-1] ~<user>/... tilde expansion (if /etc/passwd has root -> /root)
    if fs::read_to_string("/etc/passwd")
        .is_ok_and(|p| p.lines().any(|l| l.starts_with("root:") && l.split(':').nth(5) == Some("/root")))
    {
        assert_verdict(
            "p0_1_tilde_root_write",
            &agy_write("~root/.ptg-selftest-root-locked.conf", "x"),
            false,
            "deny",
        );
        assert_verdict(
            "p0_1_tilde_root_rm",
            &agy_cmd("rm -f ~root/.ptg-selftest-root-locked.conf"),
            false,
            "deny",
        );
    }

    // [P0-2] Symlink + `..` traversal resolves symlink BEFORE `..`
    #[cfg(unix)]
    {
        let slink_s = slink_to_deep.to_string_lossy().into_owned();
        assert_verdict(
            "p0_2_slink_dotdot_rm",
            &agy_cmd(&format!("rm -f {slink_s}/../secret.conf")),
            false,
            "deny",
        );
        assert_verdict(
            "p0_2_slink_dotdot_write",
            &agy_write(&format!("{slink_s}/../secret.conf"), "x"),
            false,
            "deny",
        );
        assert_verdict(
            "p0_2_slink_dotdot_cd_rm",
            &agy_cmd(&format!("cd {slink_s}/.. && rm -f secret.conf")),
            false,
            "deny",
        );
    }

    // [P0-3] 50,000 nested `"$("` does not stack-overflow (exit 0, no abort) and fails closed cleanly
    let stack_bomb_clean = agy_cmd(&format!("echo {}", "\"$(".repeat(50_000)));
    let (rc_b1, out_b1, err_b1) = run_bin(&bin, &[], &stack_bomb_clean, &home, &[]);
    assert_eq!(rc_b1, 0, "stack bomb crashed: rc={rc_b1} err={err_b1}");
    assert_eq!(classify_wire_output(&out_b1, false, "p0_3_bomb_failclosed"), "deny");
    assert!(out_b1.contains("max depth (2)"), "expected depth fail-closed: {out_b1:?}");

    let stack_bomb_evil = agy_cmd(&format!("echo {} pkill -f foo", "\"$(".repeat(50_000)));
    assert_verdict("p0_3_bomb_failclosed_rx", &stack_bomb_evil, false, "deny");

    // [P0-4] & [P1-6] Resource DoS: FIFO, /dev/zero, /proc/kallsyms, and >1 MiB config files
    #[cfg(unix)]
    {
        let fifo_path = td.join("test.fifo");
        let mkfifo_ok = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success());
        if mkfifo_ok {
            let fifo_s = fifo_path.to_string_lossy().into_owned();
            // FIFO as `< file` redirect must return promptly without hanging
            let t0 = Instant::now();
            assert_verdict(
                "p0_4_fifo_stdin_redir",
                &agy_cmd(&format!("pure-discord send --stdin < {fifo_s}")),
                false,
                "allow",
            );
            assert!(t0.elapsed().as_secs() < 2, "FIFO stdin redirect hung!");

            // FIFO as protected-paths.json must fail closed without hanging
            let t1 = Instant::now();
            let (rc_fp, out_fp, _) = run_bin(
                &bin,
                &[],
                &agy_cmd("echo hi"),
                &home,
                &[("PURE_PROTECTED_PATHS_FILE", Some(&fifo_s))],
            );
            assert_eq!(rc_fp, 0);
            assert_eq!(classify_wire_output(&out_fp, false, "p0_4_fifo_prot"), "deny");
            assert!(t1.elapsed().as_secs() < 2, "FIFO protected-paths hung!");

            // FIFO as banned-terms.json must fail closed (rc=2) without hanging
            let t2 = Instant::now();
            let (rc_fb, out_fb, _) = run_bin(
                &bin,
                &[],
                &agy_cmd("pure-discord send 'Verified via tests.'"),
                &home,
                &[("PURE_BANNED_TERMS_FILE", Some(&fifo_s))],
            );
            assert_eq!(rc_fb, 0);
            assert_eq!(classify_wire_output(&out_fb, false, "p0_4_fifo_banned"), "deny");
            assert!(t2.elapsed().as_secs() < 2, "FIFO banned-terms hung!");
        }

        if Path::new("/dev/zero").exists() {
            assert_verdict(
                "p0_4_devzero_stdin_redir",
                &agy_cmd("pure-discord send --stdin < /dev/zero"),
                false,
                "allow",
            );
            let (_, out_dz_p, _) = run_bin(
                &bin,
                &[],
                &agy_cmd("echo hi"),
                &home,
                &[("PURE_PROTECTED_PATHS_FILE", Some("/dev/zero"))],
            );
            assert_eq!(classify_wire_output(&out_dz_p, false, "p0_4_devzero_prot"), "deny");

            let (_, out_dz_b, _) = run_bin(
                &bin,
                &[],
                &agy_cmd("pure-discord send 'Verified via tests.'"),
                &home,
                &[("PURE_BANNED_TERMS_FILE", Some("/dev/zero"))],
            );
            assert_eq!(classify_wire_output(&out_dz_b, false, "p0_4_devzero_banned"), "deny");
        }

        if Path::new("/proc/kallsyms").exists() {
            assert_verdict(
                "p0_4_proc_kallsyms_stdin_redir",
                &agy_cmd("pure-discord send --stdin < /proc/kallsyms"),
                false,
                "allow",
            );
            let (_, out_pk_p, _) = run_bin(
                &bin,
                &[],
                &agy_cmd("echo hi"),
                &home,
                &[("PURE_PROTECTED_PATHS_FILE", Some("/proc/kallsyms"))],
            );
            assert_eq!(classify_wire_output(&out_pk_p, false, "p0_4_kallsyms_prot"), "deny");
        }
    }

    // Oversized (> 1 MiB) protected-paths.json and banned-terms.json fail closed (P1-6)
    let big_cfg = td.join("big.json");
    let mut big_body = String::from("{\"version\":1,\"rules\":[],\"pad\":\"");
    big_body.push_str(&"a".repeat(1_100_000));
    big_body.push_str("\"}");
    fs::write(&big_cfg, &big_body).unwrap();
    let (_, out_big_p, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("echo hi"),
        &home,
        &[("PURE_PROTECTED_PATHS_FILE", Some(big_cfg.to_str().unwrap()))],
    );
    assert_eq!(classify_wire_output(&out_big_p, false, "p1_6_big_prot"), "deny");

    let (_, out_big_b, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("pure-discord send 'Verified via tests.'"),
        &home,
        &[("PURE_BANNED_TERMS_FILE", Some(big_cfg.to_str().unwrap()))],
    );
    assert_eq!(classify_wire_output(&out_big_b, false, "p1_6_big_banned"), "deny");

    // [P0-5] Noclobber `>|`, `&>`, `&>>`, `>&`, and bash `|&`
    assert_verdict("p0_5_noclobber", &agy_cmd(&format!("echo x >| {secret_s}")), false, "deny");
    assert_verdict("p0_5_ampgt", &agy_cmd(&format!("echo x &>{secret_s}")), false, "deny");
    assert_verdict("p0_5_ampappend", &agy_cmd(&format!("echo x &>>{secret_s}")), false, "deny");
    assert_verdict("p0_5_gtamp_file", &agy_cmd(&format!("echo x >&{secret_s}")), false, "deny");
    assert_verdict("p0_5_pipe_amp_bash", &agy_cmd(&format!("echo 'rm -f {secret_s}' |& bash")), false, "deny");
    assert_verdict("p0_5_pipe_amp_xargs", &agy_cmd(&format!("echo {secret_s} |& xargs rm -f")), false, "deny");
    assert_verdict("p0_5_pipe_amp_discord", &agy_cmd("echo '100% done' |& pure-discord send --stdin"), false, "deny");

    // [P0-6] POSIX backslash & mixed-quoted heredoc delimiters
    for (lbl, cmd) in [
        ("p0_6_bs_eof", "pure-discord send --stdin <<\\EOF\n100% done\nEOF\n"),
        ("p0_6_tab_bs_eof", "pure-discord send --stdin <<-\\EOF\n\t100% done\n\tEOF\n"),
        ("p0_6_mid_bs_eof", "pure-discord send --stdin <<E\\OF\n100% done\nEOF\n"),
        ("p0_6_mixed_q_eof", "pure-discord send --stdin <<'E'OF\n100% done\nEOF\n"),
    ] {
        assert_verdict(lbl, &agy_cmd(cmd), false, "deny");
    }
    assert_verdict(
        "p0_6_bs_eof_clean",
        &agy_cmd("pure-discord send --stdin <<\\EOF\nVerified via tests.\nEOF\n"),
        false,
        "allow",
    );

    // [P0-7] `eval` builtin + leading/attached redirections
    assert_verdict("p0_7_eval_quoted", &agy_cmd(&format!(r#"eval "rm -f {secret_s}""#)), false, "deny");
    assert_verdict("p0_7_eval_unquoted", &agy_cmd(&format!("eval rm -f {secret_s}")), false, "deny");
    assert_verdict("p0_7_eval_ddash", &agy_cmd(&format!("eval -- rm -f {secret_s}")), false, "deny");
    assert_verdict("p0_7_eval_depth", &agy_cmd(r#"eval "eval 'eval echo hi'""#), false, "deny");
    assert_verdict("p0_7_eval_benign", &agy_cmd(r#"eval "echo hello""#), false, "allow");
    assert_verdict("p0_7_leading_lt_rm", &agy_cmd(&format!("</dev/null rm -f {secret_s}")), false, "deny");
    assert_verdict("p0_7_leading_2gt_sys", &agy_cmd("2>/dev/null systemctl disable demo-guard.timer"), false, "deny");
    assert_verdict("p0_7_attached_lt_rm", &agy_cmd(&format!("rm -f</dev/null {secret_s}")), false, "deny");
    assert_verdict("p0_7_leading_lt_discord", &agy_cmd(&format!("< {bad_msg_s} pure-discord send --stdin")), false, "deny");
    assert_verdict("p0_7_leading_hs_discord", &agy_cmd("<<< '100% done' pure-discord send --stdin"), false, "deny");
    assert_verdict("p0_7_attached_hs_discord", &agy_cmd("pure-discord send --stdin<<<'100% done'"), false, "deny");
    assert_verdict("p0_7_attached_lt_discord", &agy_cmd(&format!("pure-discord send --stdin<{bad_msg_s}")), false, "deny");
    assert_verdict("p0_7_attached_lt_clean", &agy_cmd(&format!("pure-discord send --stdin<{clean_msg_s}")), false, "allow");

    // [P1-1] `apply_patch` `*** Move to:` secret bypass (`.example` -> `.py`) & source protection
    let fake_gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
    let move_secret_patch = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{}}}",
        jstr(&format!(
            "*** Begin Patch\n*** Update File: /tmp/foo.example\n*** Move to: /tmp/foo.py\n@@\n+TOKEN = '{fake_gh}'\n*** End Patch\n"
        ))
    );
    assert_verdict("p1_1_move_example_to_py_secret", &move_secret_patch, true, "deny");
    let move_from_prot_patch = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{}}}",
        jstr(&format!(
            "*** Begin Patch\n*** Update File: {secret_s}\n*** Move to: /tmp/unprot.txt\n@@\n+x\n*** End Patch\n"
        ))
    );
    assert_verdict("p1_1_move_from_prot_still_denied", &move_from_prot_patch, true, "deny");

    // [P1-2] Single-arg quoted `nft` commands
    assert_verdict("p1_2_nft_quoted_flush", &agy_cmd("nft 'flush ruleset'"), false, "deny");
    assert_verdict("p1_2_nft_quoted_del", &agy_cmd("nft 'delete table inet demo_guard_tbl'"), false, "deny");
    assert_verdict("p1_2_nft_semi_flush", &agy_cmd("nft 'list ruleset; flush ruleset'"), false, "deny");
    assert_verdict("p1_2_nft_quoted_list_ok", &agy_cmd("nft 'list ruleset'"), false, "allow");

    // [P1-3] Wrapper & interpreter flag bypasses
    assert_verdict("p1_3_find_L", &agy_cmd(&format!("find -L {rw_s} -delete")), false, "deny");
    assert_verdict("p1_3_find_H_exec", &agy_cmd(&format!("find -H {rw_s} -exec rm {{}} \\;")), false, "deny");
    assert_verdict("p1_3_find_O3", &agy_cmd(&format!("find -O3 {rw_s} -delete")), false, "deny");
    assert_verdict("p1_3_find_D_stat", &agy_cmd(&format!("find -D stat {rw_s} -delete")), false, "deny");
    assert_verdict("p1_3_cp_attached_t", &agy_cmd(&format!("cp -t{prot_dir_s} /tmp/secret.conf")), false, "deny");
    assert_verdict("p1_3_cp_cluster_rt", &agy_cmd(&format!("cp -rt{prot_dir_s} /tmp/secret.conf")), false, "deny");
    assert_verdict("p1_3_env_S_trailing_rm", &agy_cmd(&format!(r#"env -S"rm -f" {secret_s}"#)), false, "deny");
    assert_verdict("p1_3_env_S_trailing_sys", &agy_cmd(r#"env -S"systemctl disable" demo-guard.timer"#), false, "deny");
    assert_verdict("p1_3_sudo_D", &agy_cmd(&format!("sudo -D {prot_dir_s} rm -f secret.conf")), false, "deny");
    assert_verdict("p1_3_sudo_chdir_eq", &agy_cmd(&format!("sudo --chdir={prot_dir_s} rm -f secret.conf")), false, "deny");
    assert_verdict("p1_3_sudo_D_attached", &agy_cmd(&format!("sudo -D{prot_dir_s} rm -f secret.conf")), false, "deny");
    assert_verdict("p1_3_py_uc", &agy_cmd(&format!(r#"python3 -uc "open('{secret_s}','w').write('x')""#)), false, "deny");
    assert_verdict("p1_3_py_c_attached", &agy_cmd(&format!(r#"python3 -c"open('{secret_s}','w').write('x')""#)), false, "deny");
    assert_verdict("p1_3_node_eval", &agy_cmd(&format!(r#"node --eval "require('fs').writeFileSync('{secret_s}','x')""#)), false, "deny");
    assert_verdict("p1_3_node_eval_eq", &agy_cmd(&format!(r#"node --eval="require('fs').writeFileSync('{secret_s}','x')""#)), false, "deny");
    assert_verdict("p1_3_node_p", &agy_cmd(&format!(r#"node -p "require('fs').writeFileSync('{secret_s}','x')""#)), false, "deny");
    assert_verdict("p1_3_perl_i_e_fallthrough", &agy_cmd(&format!(r#"perl -i -e "open(my \$f, '>', '{secret_s}'); print \$f 'x'" /tmp/harmless.txt"#)), false, "deny");

    // [P1-4] reply_lint `$'...'`, quote-aware redirect search, and nested `bash -c`
    assert_verdict("p1_4_ansic_then_send", &agy_cmd(r"echo $'\'' && pure-discord send '100% done'"), false, "deny");
    assert_verdict("p1_4_quoted_lt_title", &agy_cmd(&format!("pure-discord send --title 'a < b' --stdin < {bad_msg_s}")), false, "deny");
    assert_verdict("p1_4_quoted_hs_title", &agy_cmd("pure-discord send --title 'a <<< b' --stdin <<< '100% done'"), false, "deny");
    assert_verdict("p1_4_bash_c_discord", &agy_cmd(r#"bash -c "pure-discord send '100% done'""#), false, "deny");
    assert_verdict("p1_4_sh_c_discord_hs", &agy_cmd(r#"sh -c "pure-discord send --stdin <<< '100% done'""#), false, "deny");
    assert_verdict("p1_4_eval_discord", &agy_cmd(r#"eval "pure-discord send '100% done'""#), false, "deny");
    assert_verdict("p1_4_bash_c_discord_ok", &agy_cmd(r#"bash -c "pure-discord send 'Verified via tests.'""#), false, "allow");
    assert_verdict("p1_4_cont_discord", &agy_cmd("pure-discord \\\nsend '100% done'"), false, "deny");

    // [P1-5] Quote-split env override, `case`-in-`$()`, and `\<newline>` continuation
    assert_verdict("p1_5_qsplit_env_override", &agy_cmd(r#"PURE_DISCORD_STRICT"_LINT"=0 pure-discord send 'hi'"#), false, "deny");
    assert_verdict("p1_5_line_cont_rm", &agy_cmd(&format!("r\\\nm -f {secret_s}")), false, "deny");
    assert_verdict("p1_5_line_cont_env", &agy_cmd("PURE_BANNED_\\\nTERMS_FILE=/tmp/x pure-discord send 'hi'"), false, "deny");
    assert_verdict("p1_5_case_in_subst", &agy_cmd(&format!("echo $(case x in x) rm -f {secret_s}; esac)")), false, "deny");
    assert_verdict("p1_5_case_second_arm", &agy_cmd(&format!("echo $(case x in a) echo ok;; b) rm -f {secret_s};; esac)")), false, "deny");
    assert_verdict("p1_5_case_benign", &agy_cmd("echo $(case x in a) echo ok;; esac)"), false, "allow");
    assert_verdict("p1_5_echo_case_benign", &agy_cmd("echo $(echo case)"), false, "allow");

    // [P2-2] Codex `exec_command` `tool_input.workdir` overrides top-level `payload.cwd`
    let codex_workdir = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"cwd\":\"/tmp\",\"tool_name\":\"exec_command\",\"tool_input\":{{\"cmd\":\"rm -f secret.conf\",\"workdir\":{}}}}}",
        jstr(&prot_dir_s)
    );
    assert_verdict("p2_2_codex_workdir", &codex_workdir, true, "deny");

    // [P2-3] `taskset` combined short flags & `xargs systemctl`
    assert_verdict("p2_3_taskset_ac0", &agy_cmd(&format!("taskset -ac0 rm -f {secret_s}")), false, "deny");
    assert_verdict("p2_3_taskset_ac_sp", &agy_cmd(&format!("taskset -ac 0 rm -f {secret_s}")), false, "deny");
    assert_verdict("p2_3_taskset_c0", &agy_cmd(&format!("taskset -c0 rm -f {secret_s}")), false, "deny");
    assert_verdict("p2_3_taskset_cp_ok", &agy_cmd("taskset -cp 1234"), false, "allow");
    assert_verdict("p2_3_xargs_systemctl", &agy_cmd("echo demo-guard.timer | xargs systemctl disable"), false, "deny");
    assert_verdict("p2_3_pipe_amp_xargs_sys", &agy_cmd("echo demo-guard.timer |& xargs systemctl stop"), false, "deny");
    assert_verdict("p2_3_xargs_sys_status_ok", &agy_cmd("echo demo-guard.timer | xargs systemctl status"), false, "allow");

    // --- Round 2 Dual-Axis Review surgical fixes (2 P0 / 2 P1) ---

    // [R2 P0-1] Deep `case` arm chain must fail closed cleanly in <20ms without stack overflow
    for (lbl, reps) in [("r2_p0_1_case_500", 500usize), ("r2_p0_1_case_5000", 5000usize)] {
        let chain = format!("{}echo ok", "a) ".repeat(reps));
        let t0 = Instant::now();
        let (rc, out, err) = run_bin(&bin, &[], &agy_cmd(&chain), &home, &[]);
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(rc, 0, "[{lbl}] crashed: rc={rc} err={err}");
        assert_eq!(classify_wire_output(&out, false, lbl), "deny");
        assert!(
            out.contains("max depth (2)"),
            "[{lbl}] expected depth fail-closed: {out:?}"
        );
        assert!(
            elapsed_ms < 250,
            "[{lbl}] unexpectedly slow ({elapsed_ms}ms)"
        );
    }

    // [R2 P0-2] Attached & chained output redirections
    assert_verdict("r2_p0_2_attached_gt", &agy_cmd(&format!("echo x>{secret_s}")), false, "deny");
    assert_verdict("r2_p0_2_attached_append", &agy_cmd(&format!("echo x>>{secret_s}")), false, "deny");
    assert_verdict("r2_p0_2_attached_clobber", &agy_cmd(&format!("echo x>|{secret_s}")), false, "deny");
    assert_verdict("r2_p0_2_chained_gt", &agy_cmd(&format!("echo x >/tmp/ok>{secret_s}")), false, "deny");
    assert_verdict("r2_p0_2_quoted_gt_ok", &agy_cmd("echo 'a>b'"), false, "allow");
    assert_verdict("r2_p0_2_fd_dup_ok", &agy_cmd("echo hello 2>&1"), false, "allow");
    assert_verdict("r2_p0_2_devnull_ok", &agy_cmd("echo x >/dev/null"), false, "allow");

    // [R2 P1-1] Residual `case`-in-`$()` bypasses
    assert_verdict(
        "r2_p1_1_if_then_case",
        &agy_cmd(&format!("echo $(if true; then case x in x) rm -f {secret_s};; esac; fi)")),
        false,
        "deny",
    );
    assert_verdict(
        "r2_p1_1_case_cmdsubst_word",
        &agy_cmd(&format!("echo $(case $(echo x) in x) rm -f {secret_s};; esac)")),
        false,
        "deny",
    );
    assert_verdict(
        "r2_p1_1_case_spaced_arm",
        &agy_cmd(&format!("echo $(case b in a) echo ok;; b ) rm -f {secret_s};; esac)")),
        false,
        "deny",
    );
    assert_verdict(
        "r2_p1_1_case_paren_arm",
        &agy_cmd(&format!("echo $(case b in a) echo ok;; ( b ) rm -f {secret_s};; esac)")),
        false,
        "deny",
    );
    assert_verdict(
        "r2_p1_1_case_paren_arm_benign",
        &agy_cmd("echo $(case b in (a) echo ok;; ( b ) echo fine;; esac)"),
        false,
        "allow",
    );

    // [R2 P1-2] `reply_lint.rs` fast-path bypass via `\<newline>`, `\x`, and quote-splits
    assert_verdict("r2_p1_2_cont_bin", &agy_cmd("pure-dis\\\ncord send '100% done'"), false, "deny");
    assert_verdict("r2_p1_2_cont_send", &agy_cmd("pure-discord se\\\nnd '100% done'"), false, "deny");
    assert_verdict("r2_p1_2_qsplit_bin", &agy_cmd(r#"pure-"discord" send '100% done'"#), false, "deny");
    assert_verdict("r2_p1_2_qsplit_send", &agy_cmd(r#"pure-discord s"e"nd '100% done'"#), false, "deny");
    assert_verdict("r2_p1_2_bs_escape_bin", &agy_cmd(r"pure-dis\cord send '100% done'"), false, "deny");
    assert_verdict("r2_p1_2_leading_q_bin", &agy_cmd("pure-discord 's'end '100% done'"), false, "deny");
    assert_verdict("r2_p1_2_qsplit_clean_ok", &agy_cmd(r#"pure-"discord" send 'Verified via tests.'"#), false, "allow");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn fail_closed_protected_paths_and_regex_parity() {
    let td = make_temp_dir("ptg-failclosed");
    let home = td.join("home");
    let cfg_dir = home.join(".config/pure");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_path = cfg_dir.join("protected-paths.json");
    let bin = rust_bin();

    let bad_configs = [
        ("invalid_json", "{not valid json"),
        ("root_string", "\"hello\""),
        ("root_int", "42"),
        ("rules_not_list", r#"{"version":1,"rules":"nope"}"#),
        ("rule_not_dict", r#"{"version":1,"rules":["nope"]}"#),
        ("paths_not_list", r#"{"version":1,"rules":[{"paths":"/etc/passwd"}]}"#),
        ("paths_int", r#"{"version":1,"rules":[{"paths":123}]}"#),
        ("paths_bool", r#"{"version":1,"rules":[{"paths":true}]}"#),
        ("units_int", r#"{"version":1,"rules":[{"units":42}]}"#),
        ("path_item_not_str", r#"{"version":1,"rules":[{"paths":[123]}]}"#),
        ("block_reads_not_bool", r#"{"version":1,"rules":[{"block_reads":"yes"}]}"#),
        ("regex_field_not_list", r#"{"version":1,"rules":[{"blocked_bash_regexes":"foo"}]}"#),
    ];
    let tool_probes = [
        ("run_command", agy_cmd("echo hi"), false),
        ("write_file", agy_write("/tmp/a.txt", "ok"), false),
        ("edit_file", agy_edit("/tmp/a.txt", "ok"), false),
        ("read_file", agy_read("/tmp/a.txt"), false),
        (
            "apply_patch",
            r#"{"tool_name":"apply_patch","tool_input":"*** Begin Patch\n*** Update File: /tmp/a.txt\n@@\n-a\n+b\n*** End Patch\n"}"#
                .to_string(),
            true,
        ),
    ];

    for (label, raw_cfg) in &bad_configs {
        fs::write(&cfg_path, raw_cfg).unwrap();
        for (tname, probe, is_cc) in &tool_probes {
            let (rc, out, err) = run_bin(&bin, &[], probe, &home, &[]);
            assert_eq!(rc, 0, "{label}/{tname} rc={rc} err={err}");
            assert_eq!(
                classify_wire_output(&out, *is_cc, &format!("{label}/{tname}")),
                "deny",
                "{label}/{tname} failed open: {out:?}"
            );
            assert!(out.contains("protected-paths") && out.contains("fix="), "{out:?}");
        }
    }

    // Mutation check: valid empty rules flips deny -> allow; corrupting flips allow -> deny.
    fs::write(&cfg_path, r#"{"version": 1, "rules": []}"#).unwrap();
    let (_, out_mut_ok, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
    assert_eq!(classify_wire_output(&out_mut_ok, false, "mut_empty_allow"), "allow");
    fs::write(&cfg_path, "{broken").unwrap();
    let (_, out_mut_bad, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
    assert_eq!(classify_wire_output(&out_mut_bad, false, "mut_corrupt_deny"), "deny");
    assert!(out_mut_bad.contains("fix="), "{out_mut_bad:?}");

    // Broken symlink fails closed; valid symlink allows; directory fails closed.
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&cfg_path);
        symlink(td.join("missing.json"), &cfg_path).unwrap();
        let (_, out_broken, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
        assert_eq!(classify_wire_output(&out_broken, false, "broken_sym"), "deny");
        assert!(out_broken.contains("fix="), "{out_broken:?}");

        let real_cfg = td.join("real.json");
        fs::write(&real_cfg, r#"{"version":1,"rules":[]}"#).unwrap();
        let _ = fs::remove_file(&cfg_path);
        symlink(&real_cfg, &cfg_path).unwrap();
        let (_, out_good_sym, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
        assert_eq!(classify_wire_output(&out_good_sym, false, "good_sym"), "allow");

        let _ = fs::remove_file(&cfg_path);
        fs::create_dir(&cfg_path).unwrap();
        let (_, out_dir, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
        assert_eq!(classify_wire_output(&out_dir, false, "dir_cfg"), "deny");
        assert!(out_dir.contains("fix="), "{out_dir:?}");
        fs::remove_dir(&cfg_path).unwrap();

        // Unreadable 000 file and unreadable parent dir fail closed (when non-root)
        if pure_common::fs::current_euid() != 0 {
            fs::write(&cfg_path, r#"{"rules":[]}"#).unwrap();
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o000)).unwrap();
            let (_, out_unr, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(classify_wire_output(&out_unr, false, "unreadable_cfg"), "deny");
            assert!(out_unr.contains("fix="), "{out_unr:?}");

            let locked_dir = td.join("locked-parent");
            fs::create_dir_all(&locked_dir).unwrap();
            let locked_cfg = locked_dir.join("protected-paths.json");
            fs::write(&locked_cfg, r#"{"rules":[]}"#).unwrap();
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let (_, out_ld, _) = run_bin(
                &bin,
                &[],
                &agy_cmd("echo hi"),
                &home,
                &[("PURE_PROTECTED_PATHS_FILE", Some(locked_cfg.to_str().unwrap()))],
            );
            fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(classify_wire_output(&out_ld, false, "unreadable_parent_dir"), "deny");
            assert!(out_ld.contains("fix="), "{out_ld:?}");
        }
    }

    // Malformed regex fails closed on run_command (agy + Claude Bash) while keeping non-bash path rules active.
    let prot_target = td.join("locked.txt").to_string_lossy().into_owned();
    fs::write(
        &cfg_path,
        format!(
            r#"{{"version":1,"rules":[{{"paths":[{}],"reason":"path lock"}},{{"blocked_bash_regexes":["[unclosed"],"reason":"bad rx rule"}}]}}"#,
            jstr(&prot_target)
        ),
    )
    .unwrap();
    let (_, out_cmd, _) = run_bin(&bin, &[], &agy_cmd("echo safe"), &home, &[]);
    assert_eq!(classify_wire_output(&out_cmd, false, "bad_rx_cmd"), "deny");
    assert!(out_cmd.contains("bad rx rule") && out_cmd.contains("fix="));
    let (_, out_cc_cmd, _) = run_bin(&bin, &[], &cc_bash("echo safe"), &home, &[]);
    assert_eq!(classify_wire_output(&out_cc_cmd, true, "bad_rx_cc_bash"), "deny");
    assert!(out_cc_cmd.contains("bad rx rule") && out_cc_cmd.contains("fix="));
    let (_, out_wf, _) = run_bin(&bin, &[], &agy_write(&prot_target, "x"), &home, &[]);
    assert_eq!(classify_wire_output(&out_wf, false, "bad_rx_wf"), "deny");
    assert!(out_wf.contains("path lock"));
    let (_, out_rf, _) = run_bin(&bin, &[], &agy_read("/tmp/unrelated.txt"), &home, &[]);
    assert_eq!(classify_wire_output(&out_rf, false, "bad_rx_rf"), "allow");

    // Non-string & overflow regex both fail closed on run_command
    for (bad_rx, want_sub) in [
        (r#"{"version":1,"rules":[{"blocked_bash_regexes":[123],"reason":"non-str rx"}]}"#, "fix="),
        (r#"{"version":1,"rules":[{"blocked_bash_regexes":["a{99999999999999999999999999}"],"reason":"overflow rx"}]}"#, "overflow rx"),
    ] {
        fs::write(&cfg_path, bad_rx).unwrap();
        let (_, out, _) = run_bin(&bin, &[], &agy_cmd("echo safe"), &home, &[]);
        assert_eq!(classify_wire_output(&out, false, "bad_rx_variant"), "deny");
        assert!(out.contains("fix=") && out.contains(want_sub), "{out:?}");
    }

    // Mutation: fixing regex flips run_command deny -> allow.
    fs::write(
        &cfg_path,
        r#"{"version":1,"rules":[{"blocked_bash_regexes":["\\bnever_hit\\b"],"reason":"ok"}]}"#,
    )
    .unwrap();
    let (_, out_rx_fixed, _) = run_bin(&bin, &[], &agy_cmd("echo safe"), &home, &[]);
    assert_eq!(classify_wire_output(&out_rx_fixed, false, "rx_fixed_allow"), "allow");

    // Absent default protected-paths.json allows cleanly.
    let _ = fs::remove_file(&cfg_path);
    let (_, out_absent_def, _) = run_bin(&bin, &[], &agy_cmd("echo hi"), &home, &[]);
    assert_eq!(classify_wire_output(&out_absent_def, false, "absent_default_allow"), "allow");

    // Explicit PURE_PROTECTED_PATHS_FILE env var semantics
    let custom_cfg = td.join("custom-prot.json");
    fs::write(
        &custom_cfg,
        format!(
            r#"{{"version":1,"rules":[{{"paths":[{}],"reason":"env override lock"}}]}}"#,
            jstr(&prot_target)
        ),
    )
    .unwrap();
    let (_, out_env_hit, _) = run_bin(
        &bin,
        &[],
        &agy_write(&prot_target, "x"),
        &home,
        &[("PURE_PROTECTED_PATHS_FILE", Some(custom_cfg.to_str().unwrap()))],
    );
    assert_eq!(classify_wire_output(&out_env_hit, false, "env_prot_hit"), "deny");
    assert!(out_env_hit.contains("env override lock"));

    // Empty or missing explicit PURE_PROTECTED_PATHS_FILE must fail closed
    let (_, out_env_empty, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("echo hi"),
        &home,
        &[("PURE_PROTECTED_PATHS_FILE", Some(""))],
    );
    assert_eq!(classify_wire_output(&out_env_empty, false, "env_prot_empty"), "deny");

    let missing_s = td.join("does-not-exist.json").to_string_lossy().into_owned();
    let (_, out_env_miss, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("echo hi"),
        &home,
        &[("PURE_PROTECTED_PATHS_FILE", Some(&missing_s))],
    );
    assert_eq!(classify_wire_output(&out_env_miss, false, "env_prot_miss"), "deny");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn in_process_reply_lint_banned_terms_fail_closed() {
    let td = make_temp_dir("ptg-banned");
    let home = td.join("home");
    let cfg_dir = home.join(".config/pure");
    fs::create_dir_all(&cfg_dir).unwrap();
    let bin = rust_bin();

    // 1. Valid banned-terms.json blocks banned term (including fenced block & zero-width evasion)
    let bt_file = cfg_dir.join("banned-terms.json");
    fs::write(
        &bt_file,
        r#"[{"term":"禁止詞組","replacement":"允許詞","rule":"owner_ban"}]"#,
    )
    .unwrap();

    for cmd in [
        "pure-discord send '這是禁止詞組'",
        "pure-discord send '這是禁止\u{200b}詞組'",
        "pure-discord send --stdin <<'EOF'\n```\n禁止詞組\n```\nEOF\n",
    ] {
        let (_, out, _) = run_bin(&bin, &[], &agy_cmd(cmd), &home, &[]);
        assert_eq!(
            classify_wire_output(&out, false, "banned_hit"),
            "deny",
            "cmd={cmd} out={out}"
        );
        assert!(out.contains("owner_ban") && out.contains("fix="), "{out}");
    }

    let (_, out_ok, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("pure-discord send '改用允許詞已驗證。'"),
        &home,
        &[],
    );
    assert_eq!(classify_wire_output(&out_ok, false, "banned_ok"), "allow");

    // 2. Malformed banned-terms.json fails closed (rc=2 equivalent) for both pure-discord and chief-discord.py
    fs::write(&bt_file, "{broken json").unwrap();
    for (lbl, cmd) in [
        ("banned_malformed_pure", "pure-discord send 'Clean message.'"),
        ("banned_malformed_chief", "python3 coo/debian/chief-discord.py send 'Clean text.'"),
    ] {
        let (_, out_bad, _) = run_bin(&bin, &[], &agy_cmd(cmd), &home, &[]);
        assert_eq!(classify_wire_output(&out_bad, false, lbl), "deny");
        assert!(out_bad.contains("rc=2") && out_bad.contains("fix="), "{out_bad}");
    }

    // 2b. Empty whitespace file, directory, broken symlink, and unreadable 000 banned-terms.json fail closed (rc=2)
    fs::write(&bt_file, "   \n").unwrap();
    let (_, out_ws, _) = run_bin(&bin, &[], &agy_cmd("pure-discord send 'Clean message.'"), &home, &[]);
    assert_eq!(classify_wire_output(&out_ws, false, "banned_ws_file"), "deny");
    assert!(out_ws.contains("rc=2") && out_ws.contains("fix="), "{out_ws}");

    let bt_dir = td.join("bt-dir");
    fs::create_dir_all(&bt_dir).unwrap();
    let (_, out_bt_dir, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("pure-discord send 'Clean message.'"),
        &home,
        &[("PURE_BANNED_TERMS_FILE", Some(bt_dir.to_str().unwrap()))],
    );
    assert_eq!(classify_wire_output(&out_bt_dir, false, "banned_dir_env"), "deny");
    assert!(out_bt_dir.contains("rc=2") && out_bt_dir.contains("fix="), "{out_bt_dir}");

    #[cfg(unix)]
    {
        let _ = fs::remove_file(&bt_file);
        symlink(td.join("missing-banned.json"), &bt_file).unwrap();
        let (_, out_bt_sym, _) = run_bin(&bin, &[], &agy_cmd("pure-discord send 'Clean message.'"), &home, &[]);
        assert_eq!(classify_wire_output(&out_bt_sym, false, "banned_broken_sym"), "deny");
        assert!(out_bt_sym.contains("rc=2") && out_bt_sym.contains("fix="), "{out_bt_sym}");
        let _ = fs::remove_file(&bt_file);

        if pure_common::fs::current_euid() != 0 {
            fs::write(&bt_file, "[]").unwrap();
            fs::set_permissions(&bt_file, fs::Permissions::from_mode(0o000)).unwrap();
            let (_, out_bt_unr, _) = run_bin(&bin, &[], &agy_cmd("pure-discord send 'Clean message.'"), &home, &[]);
            fs::set_permissions(&bt_file, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(classify_wire_output(&out_bt_unr, false, "banned_unreadable"), "deny");
            assert!(out_bt_unr.contains("rc=2") && out_bt_unr.contains("fix="), "{out_bt_unr}");
        }
    }

    // 3. Explicit empty or missing PURE_BANNED_TERMS_FILE fails closed; built-in absolute rule denies with fix=
    let _ = fs::remove_file(&bt_file);
    let (_, out_abs, _) = run_bin(&bin, &[], &agy_cmd("pure-discord send '100% done'"), &home, &[]);
    assert_eq!(classify_wire_output(&out_abs, false, "builtin_abs_deny"), "deny");
    assert!(out_abs.contains("absolute") && out_abs.contains("fix="), "{out_abs}");
    let (_, out_empty_env, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("pure-discord send 'Clean message.'"),
        &home,
        &[("PURE_BANNED_TERMS_FILE", Some(""))],
    );
    assert_eq!(classify_wire_output(&out_empty_env, false, "banned_empty_env"), "deny");

    let miss_bt = td.join("missing-banned.json").to_string_lossy().into_owned();
    let (_, out_miss_env, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("pure-discord send 'Clean message.'"),
        &home,
        &[("PURE_BANNED_TERMS_FILE", Some(&miss_bt))],
    );
    assert_eq!(classify_wire_output(&out_miss_env, false, "banned_miss_env"), "deny");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn hardened_rust_guards_close_dead_code_edges() {
    let td = make_temp_dir("ptg-hardened");
    let home = td.join("home");
    let cfg_dir = home.join(".config/pure");
    fs::create_dir_all(&cfg_dir).unwrap();
    let bin = rust_bin();

    // 1. PURE_BANNED_TERMS_FILE= override in command blocked EVEN when protected-paths.json is absent!
    let (_, out_no_prot, _) = run_bin(
        &bin,
        &[],
        &agy_cmd("PURE_BANNED_TERMS_FILE=/tmp/x pure-discord send 'hi'"),
        &home,
        &[],
    );
    assert_eq!(classify_wire_output(&out_no_prot, false, "env_override_no_prot"), "deny");

    // 2. Hardened sed/awk block_reads, perl -e write, python3.14 -c write, stdbuf/taskset/builtin wrappers
    let locked = td.join("locked.conf").to_string_lossy().into_owned();
    let ro_dir = td.join("ro").to_string_lossy().into_owned();
    fs::write(
        cfg_dir.join("protected-paths.json"),
        format!(
            r#"{{"version":1,"rules":[{{"paths":[{}],"reason":"hardened lock"}},{{"path_prefixes":[{}],"block_reads":true,"reason":"hardened ro"}}]}}"#,
            jstr(&locked),
            jstr(&ro_dir)
        ),
    )
    .unwrap();

    for cmd in [
        format!(r#"perl -e "open(my $f, '>', '{locked}'); print $f 'x'""#),
        format!(r#"python3.14 -c "open('{locked}','w').write('x')""#),
        format!("sed -n '1p' {ro_dir}/secret.txt"),
        format!("awk '{{print}}' {ro_dir}/secret.txt"),
        format!("stdbuf -oL rm -f {locked}"),
        format!("taskset -c 0 rm -f {locked}"),
        format!("taskset 0x1 rm -f {locked}"),
        format!("builtin echo $(rm -f {locked})"),
    ] {
        let (_, out, _) = run_bin(&bin, &[], &agy_cmd(&cmd), &home, &[]);
        assert_eq!(
            classify_wire_output(&out, false, &cmd),
            "deny",
            "expected hardened deny for: {cmd} -> {out:?}"
        );
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn adr_context_opt_in_invariants() {
    let td = make_temp_dir("ptg-adr-ctx");
    let home = td.join("home");
    fs::create_dir_all(&home).unwrap();
    let bin = rust_bin();

    // Build an isolated temp git repo with docs/adr/ADR-0001
    let adr_repo = td.join("adr-repo");
    fs::create_dir_all(adr_repo.join(".git")).unwrap();
    let _ = pure_adr::storage::init_repo(&adr_repo).expect("init_repo");
    let draft = pure_adr::schema::AdrRecord {
        schema_version: pure_adr::schema::SCHEMA_VERSION.to_string(),
        id: "ADR-0001".to_string(),
        slug: "guard-hot-path".to_string(),
        title: "Keep hook hot path zero-dependency and fast".to_string(),
        status: "accepted".to_string(),
        date: "2027-01-02".to_string(),
        owner: "test".to_string(),
        symptoms: Vec::new(),
        proactive: true,
        paths: vec!["src/core/".to_string(), "notebooks/analysis.ipynb".to_string()],
        context: "Hook runs synchronously on every tool invocation.".to_string(),
        decision: "Invoke pure-adr in-process only on Claude Code PreToolUse allow.".to_string(),
        alternatives_rejected: vec![pure_adr::schema::RejectedAlternative {
            option: "Spawn pure-adr CLI subprocess per tool call".to_string(),
            why_rejected: "Adds fork/exec overhead and binary lookup failure modes.".to_string(),
        }],
        tradeoff_why: "Compiling pure-adr in-process keeps lookup under 2ms with zero noise.".to_string(),
        positive_effect: "Claude Code sees ADR caveats before modifying matched files.".to_string(),
        caveats: vec!["Never emit additionalContext on agy or Codex.".to_string()],
        enforced_by: vec!["coo/rust/pure-guards/src/pre_tool_guard/adr_ctx.rs".to_string()],
        rollback: "Remove --adr-context from Claude Code settings.".to_string(),
        evidence: vec!["test:adr_context_opt_in_invariants".to_string()],
        supersedes: None,
        superseded_by: None,
    };
    pure_adr::storage::create_new_adr(&adr_repo, draft).expect("create ADR-0001");

    let plain_repo = td.join("plain-repo");
    fs::create_dir_all(plain_repo.join(".git")).unwrap();

    let matched_file = adr_repo.join("src/core/engine.rs").to_string_lossy().into_owned();
    let matched_nb = adr_repo.join("notebooks/analysis.ipynb").to_string_lossy().into_owned();
    let unrelated_file = adr_repo.join("docs/README.md").to_string_lossy().into_owned();
    let plain_file = plain_repo.join("src/core/engine.rs").to_string_lossy().into_owned();
    let outside_file = td.join("outside.rs").to_string_lossy().into_owned();
    let adr_repo_s = adr_repo.to_string_lossy().into_owned();

    // 1. Claude Code file tools (Write, Edit, MultiEdit, Read, NotebookEdit + relative cwd) emit additionalContext
    let matched_payloads = [
        ("cc_write", cc_write(&matched_file, "fn ok() {}\n")),
        ("cc_edit", cc_edit(&matched_file, "fn ok() {}")),
        (
            "cc_multiedit",
            format!(
                "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"MultiEdit\",\"tool_input\":{{\"file_path\":{},\"edits\":[{{\"new_string\":\"fn ok() {{}}\"}}]}}}},",
                jstr(&matched_file)
            )
            .trim_end_matches(',')
            .to_string(),
        ),
        ("cc_read", cc_read(&matched_file)),
        (
            "cc_notebook",
            format!(
                "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"NotebookEdit\",\"tool_input\":{{\"notebook_path\":{}}}}}",
                jstr(&matched_nb)
            ),
        ),
        (
            "cc_rel_cwd",
            format!(
                "{{\"hook_event_name\":\"PreToolUse\",\"cwd\":{},\"tool_name\":\"Edit\",\"tool_input\":{{\"file_path\":\"src/core/engine.rs\",\"new_string\":\"x\"}}}}",
                jstr(&adr_repo_s)
            ),
        ),
    ];

    for (label, payload) in &matched_payloads {
        let (rc_def, out_def, _) = run_bin(&bin, &[], payload, &home, &[]);
        assert_eq!(rc_def, 0);
        assert!(
            out_def.is_empty(),
            "[{label}] default without --adr-context must emit empty stdout, got: {out_def:?}"
        );

        let (rc_on, out_on, err_on) = run_bin(&bin, &["--adr-context"], payload, &home, &[]);
        assert_eq!(rc_on, 0, "[{label}] err={err_on}");
        let parsed =
            json::parse(&out_on).unwrap_or_else(|e| panic!("[{label}] bad json {e}: {out_on:?}"));
        let hso = parsed
            .as_object()
            .and_then(|o| o.get("hookSpecificOutput"))
            .and_then(JsonValue::as_object)
            .unwrap_or_else(|| panic!("[{label}] missing hookSpecificOutput: {out_on:?}"));
        assert_eq!(
            hso.get("hookEventName").and_then(JsonValue::as_str),
            Some("PreToolUse")
        );
        let ctx = hso
            .get("additionalContext")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            ctx.contains("ADR-0001") && ctx.contains("Do NOT re-try:"),
            "[{label}] missing ADR-0001 details in additionalContext: {ctx:?}"
        );
        assert!(
            !hso.contains_key("permissionDecision"),
            "[{label}] allow additionalContext must not include permissionDecision: {out_on:?}"
        );
    }

    // 2. Zero noise: unrelated path, repo without docs/adr, outside repo, non-file tool, PostToolUse
    for (label, payload) in [
        ("unrelated_in_adr_repo", cc_edit(&unrelated_file, "x")),
        ("plain_repo_no_adr", cc_edit(&plain_file, "x")),
        ("outside_any_git_repo", cc_edit(&outside_file, "x")),
        ("bash_non_file_tool", cc_bash("ls -la")),
        (
            "non_pretooluse_event",
            format!(
                "{{\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"Edit\",\"tool_input\":{{\"file_path\":{},\"new_string\":\"x\"}}}}",
                jstr(&matched_file)
            ),
        ),
    ] {
        let (rc, out, _) = run_bin(&bin, &["--adr-context"], &payload, &home, &[]);
        assert_eq!(rc, 0);
        assert!(
            out.is_empty(),
            "[{label}] expected zero noise (empty stdout), got: {out:?}"
        );
    }

    // 3. CRITICAL INVARIANT: agy NEVER emits hookSpecificOutput or additionalContext
    for (label, payload) in [
        ("agy_edit", agy_edit(&matched_file, "fn ok() {}")),
        ("agy_write", agy_write(&matched_file, "fn ok() {}\n")),
        ("agy_read", agy_read(&matched_file)),
    ] {
        let (rc, out, _) = run_bin(&bin, &["--adr-context"], &payload, &home, &[]);
        assert_eq!(rc, 0);
        assert_eq!(classify_wire_output(&out, false, label), "allow");
        assert!(
            !out.contains("hookSpecificOutput") && !out.contains("additionalContext"),
            "[{label}] agy emitted forbidden keys: {out:?}"
        );
    }

    // 4. CRITICAL INVARIANT: Codex NEVER emits additionalContext
    for (label, payload) in [
        (
            "codex_apply_patch",
            format!(
                "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"apply_patch\",\"tool_input\":{}}}",
                jstr(&format!(
                    "*** Begin Patch\n*** Update File: {matched_file}\n@@\n-a\n+b\n*** End Patch\n"
                ))
            ),
        ),
        (
            "codex_exec_command",
            r#"{"hook_event_name":"PreToolUse","tool_name":"exec_command","tool_input":{"cmd":"ls"}}"#
                .to_string(),
        ),
        (
            "codex_edit_with_turn_id",
            format!(
                "{{\"hook_event_name\":\"PreToolUse\",\"turn_id\":\"turn_123\",\"tool_name\":\"Edit\",\"tool_input\":{{\"file_path\":{},\"new_string\":\"x\"}}}}",
                jstr(&matched_file)
            ),
        ),
    ] {
        let (rc, out, _) = run_bin(&bin, &["--adr-context"], &payload, &home, &[]);
        assert_eq!(rc, 0);
        assert!(
            out.is_empty(),
            "[{label}] Codex must NEVER emit additionalContext: {out:?}"
        );
    }

    // 5. CRITICAL INVARIANT: Deny is NEVER overridden by --adr-context
    let fake_gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6");
    let (_, out_deny_sec, _) = run_bin(
        &bin,
        &["--adr-context"],
        &cc_write(&matched_file, &fake_gh),
        &home,
        &[],
    );
    assert_eq!(classify_wire_output(&out_deny_sec, true, "deny_secret_adr"), "deny");

    let cfg_dir = home.join(".config/pure");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("protected-paths.json"),
        format!(
            r#"{{"version":1,"rules":[{{"paths":[{}],"block_reads":true,"reason":"locked adr file"}}]}}"#,
            jstr(&matched_file)
        ),
    )
    .unwrap();
    let (_, out_deny_prot, _) = run_bin(
        &bin,
        &["--adr-context"],
        &cc_read(&matched_file),
        &home,
        &[],
    );
    assert_eq!(classify_wire_output(&out_deny_prot, true, "deny_prot_adr"), "deny");
    assert!(out_deny_prot.contains("locked adr file"));

    // 6. Real pure repo smoke check
    let real_repo = repo_root();
    if real_repo.join("docs/adr").is_dir() {
        let _ = fs::remove_file(cfg_dir.join("protected-paths.json"));
        let adr_target = real_repo
            .join("coo/rust/pure-adr/src/lib.rs")
            .to_string_lossy()
            .into_owned();
        let (rc, out, _) = run_bin(&bin, &["--adr-context"], &cc_read(&adr_target), &home, &[]);
        assert_eq!(rc, 0);
        assert!(
            out.contains("\"additionalContext\"") && out.contains("ADR-0001"),
            "expected real pure repo ADR-0001 match for pure-adr/src/lib.rs, got: {out:?}"
        );

        let guard_target = real_repo
            .join("coo/rust/pure-guards/src/lib.rs")
            .to_string_lossy()
            .into_owned();
        let (rc_g, out_g, _) = run_bin(&bin, &["--adr-context"], &cc_read(&guard_target), &home, &[]);
        assert_eq!(rc_g, 0);
        assert!(
            out_g.contains("\"additionalContext\"") && out_g.contains("ADR-0003"),
            "expected real pure repo ADR-0003 match for pure-guards/src/lib.rs, got: {out_g:?}"
        );

        let unrel = real_repo.join("README.md").to_string_lossy().into_owned();
        let (rc_u, out_u, _) = run_bin(&bin, &["--adr-context"], &cc_read(&unrel), &home, &[]);
        assert_eq!(rc_u, 0);
        assert!(
            !out_u.contains("permissionDecision"),
            "unrelated README must not deny: {out_u:?}"
        );
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn selftest_and_latency_smoke() {
    let bin = rust_bin();
    let st = Command::new(&bin)
        .arg("--selftest")
        .output()
        .expect("run --selftest");
    assert!(
        st.status.success(),
        "--selftest failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let stdout = String::from_utf8_lossy(&st.stdout);
    assert!(
        stdout.contains("PRE_TOOL_GUARD_SELFTEST_OK") && stdout.contains("SELFTEST_OK"),
        "unexpected selftest stdout: {stdout:?}"
    );

    let td = make_temp_dir("ptg-latency");
    let home = td.join("home");
    fs::create_dir_all(&home).unwrap();
    let payload = agy_cmd("ls -la");
    let t0 = Instant::now();
    for _ in 0..20 {
        let (rc, out, _) = run_bin(&bin, &[], &payload, &home, &[]);
        assert_eq!(rc, 0);
        assert_eq!(classify_wire_output(&out, false, "latency"), "allow");
    }
    let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 20.0;
    assert!(
        avg_ms < 100.0,
        "pure-pre-tool-guard debug avg latency unexpectedly slow: {avg_ms:.2}ms"
    );
    let _ = fs::remove_dir_all(&td);
}
