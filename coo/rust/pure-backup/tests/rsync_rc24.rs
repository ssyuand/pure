use pure_backup::json::{self, JsonValue};
use pure_backup::sqlite::SqliteApi;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_chief-context-backup");
const EXPECTED_EXCLUDE: &str = "/.system_generated/messages/undelivered/";

fn synth_sk() -> String {
    ["sk", "-", "testSecretToken1234567890abcd"].concat()
}

fn synth_sk_short() -> String {
    ["sk", "-", "crossing239SecretValue987654"].concat()
}

fn synth_aiza() -> String {
    ["AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6q"].concat()
}

fn synth_gh_pat() -> String {
    ["github", "_pat_", "11ABCDEFG0123456789_abcdefghij"].concat()
}

fn synth_bearer_b64() -> String {
    ["abc+def/", "ghi=jkl+mno/", "pqr=="].concat()
}

fn synth_generic(tag: &str) -> String {
    ["val_", tag, "_9876543210"].concat()
}

fn synth_b64_cred() -> String {
    ["dXNlcj", "pwYXNz", "d29yZA=="].concat()
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-backup-rc24-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn backup_cmd(home: &Path, shim_dir: Option<&Path>) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env("HOME", home)
        .env_remove("CHIEF_CONV_ID")
        .env_remove("CHIEF_BACKUP_REMOTE")
        .env_remove("CHIEF_BACKUP_RETAIN_RECENT")
        .env_remove("CHIEF_BACKUP_RETAIN_DAYS");
    if let Some(sd) = shim_dir {
        let orig = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{orig}", sd.display()));
    }
    cmd
}

fn create_source_tree(home: &Path, conv_id: &str) {
    let sq = SqliteApi::load().expect("libsqlite3 required for backup test");
    let ag = home.join(".gemini/antigravity-cli");
    let asst = home.join(".local/state/assistant");
    let brain = ag.join("brain").join(conv_id);
    fs::create_dir_all(ag.join("conversations")).unwrap();
    fs::create_dir_all(brain.join(".system_generated/logs")).unwrap();
    fs::create_dir_all(brain.join(".system_generated/messages/delivered")).unwrap();
    fs::create_dir_all(brain.join(".system_generated/messages/undelivered")).unwrap();
    fs::create_dir_all(brain.join("artifacts/.system_generated/messages/undelivered")).unwrap();
    fs::create_dir_all(&asst).unwrap();

    fs::write(
        brain.join(".system_generated/logs/transcript.jsonl"),
        "{\"turn\":1}\n",
    )
    .unwrap();
    fs::write(
        brain.join(".system_generated/messages/history.jsonl"),
        "{\"msg\":\"keep\"}\n",
    )
    .unwrap();
    fs::write(
        brain.join(".system_generated/messages/delivered/done.json"),
        "{\"status\":\"delivered\"}\n",
    )
    .unwrap();
    fs::write(
        brain.join(".system_generated/messages/undelivered/ephemeral.json"),
        "{\"status\":\"undelivered\"}\n",
    )
    .unwrap();
    fs::write(
        brain.join("artifacts/.system_generated/messages/undelivered/keep.json"),
        "{\"keep\":true}\n",
    )
    .unwrap();
    fs::write(asst.join("MEMORY.md"), "# Memory\n").unwrap();

    sq.exec_sql(
        &ag.join("conversations").join(format!("{conv_id}.db")),
        "PRAGMA journal_mode=WAL; CREATE TABLE msgs(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO msgs(body) VALUES('hello');",
    )
    .unwrap();
    sq.exec_sql(
        &ag.join("conversation_summaries.db"),
        "PRAGMA journal_mode=WAL; CREATE TABLE summaries(k TEXT, v TEXT); INSERT INTO summaries VALUES('a','b');",
    )
    .unwrap();
}

fn write_fake_rsync_shim(shim_dir: &Path) -> PathBuf {
    fs::create_dir_all(shim_dir).unwrap();
    let shim = shim_dir.join("rsync");
    let script = r#"#!/bin/sh
set -eu
if [ -n "${FAKE_RSYNC_LOG:-}" ]; then
  printf '%s\n' '---CALL---' >> "$FAKE_RSYNC_LOG"
  for a in "$@"; do
    printf '%s\n' "$a" >> "$FAKE_RSYNC_LOG"
  done
fi

args_joined="$*"
target_match=1
if [ -n "${FAKE_RSYNC_MATCH:-}" ]; then
  case "$args_joined" in
    *"$FAKE_RSYNC_MATCH"*) target_match=1 ;;
    *) target_match=0 ;;
  esac
fi

rc=0
if [ "$target_match" -eq 1 ] && [ -n "${FAKE_RSYNC_RC:-}" ]; then
  rc="$FAKE_RSYNC_RC"
fi

# Positional src and dst are the last two arguments.
src=""
dst=""
prev=""
for a in "$@"; do
  prev="$src"
  src="$dst"
  dst="$a"
done
_=$prev

if [ "$rc" -eq 0 ] || [ "$rc" -eq 24 ]; then
  if [ -d "$src" ] && [ -d "$dst" ]; then
    cp -Rp "$src". "$dst" 2>/dev/null || true
  fi
fi

if [ "$rc" -ne 0 ] && [ -n "${FAKE_RSYNC_STDERR:-}" ]; then
  printf '%s\n' "$FAKE_RSYNC_STDERR" >&2
fi
exit "$rc"
"#;
    fs::write(&shim, script).unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    shim
}

fn parse_shim_calls(log_path: &Path) -> Vec<Vec<String>> {
    let raw = fs::read_to_string(log_path).unwrap_or_default();
    let mut calls = Vec::new();
    let mut cur: Option<Vec<String>> = None;
    for line in raw.lines() {
        if line == "---CALL---" {
            if let Some(c) = cur.take() {
                calls.push(c);
            }
            cur = Some(Vec::new());
        } else if let Some(c) = cur.as_mut() {
            c.push(line.to_string());
        }
    }
    if let Some(c) = cur {
        calls.push(c);
    }
    calls
}

fn has_exact_undelivered_exclude(args: &[String]) -> bool {
    args.windows(2)
        .any(|w| w[0] == "--exclude" && w[1] == EXPECTED_EXCLUDE)
        || args
            .iter()
            .any(|a| a.strip_prefix("--exclude=") == Some(EXPECTED_EXCLUDE))
}

fn parse_json_file(path: &Path) -> JsonValue {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    json::parse(&raw).unwrap_or_else(|e| panic!("parse {}: {e}\nraw={raw}", path.display()))
}

fn run_rc24_with_stderr(label: &str, conv_id: &str, fake_err: &str) -> (String, String, JsonValue, JsonValue) {
    let root = temp_dir(label);
    let home = root.join("home");
    let dest = root.join("dest");
    let shim_dir = root.join("bin");
    create_source_tree(&home, conv_id);
    write_fake_rsync_shim(&shim_dir);

    let out = backup_cmd(&home, Some(&shim_dir))
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .env("FAKE_RSYNC_MATCH", format!("/brain/{conv_id}"))
        .env("FAKE_RSYNC_RC", "24")
        .env("FAKE_RSYNC_STDERR", fake_err)
        .output()
        .expect("run chief-context-backup");

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "rsync rc=24 must not fail ({label}):\nstdout={stdout}\nstderr={stderr}"
    );
    let manifest = parse_json_file(&dest.join("latest/manifest.json"));
    let status = parse_json_file(&dest.join("last_status.json"));
    let _ = fs::remove_dir_all(&root);
    (stdout, stderr, manifest, status)
}

#[test]
fn backup_passes_exact_undelivered_exclude_and_clean_rc0_marks_no_warnings() {
    let root = temp_dir("exclude-rc0");
    let home = root.join("home");
    let dest = root.join("dest");
    let shim_dir = root.join("bin");
    let log_path = root.join("rsync.log");
    let conv_id = "rc24-test-conv-0001";
    create_source_tree(&home, conv_id);
    write_fake_rsync_shim(&shim_dir);

    let out = backup_cmd(&home, Some(&shim_dir))
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .env("FAKE_RSYNC_LOG", &log_path)
        .env("FAKE_RSYNC_RC", "0")
        .output()
        .expect("run chief-context-backup");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected success:\nstdout={stdout}\nstderr={stderr}"
    );

    let calls = parse_shim_calls(&log_path);
    let brain_call = calls
        .iter()
        .find(|args| args.iter().any(|a| a.contains(&format!("/brain/{conv_id}"))))
        .expect("expected rsync call for brain directory");
    assert!(
        has_exact_undelivered_exclude(brain_call),
        "brain rsync call must pass exact --exclude {EXPECTED_EXCLUDE}, got args={brain_call:?}"
    );

    let manifest = parse_json_file(&dest.join("latest/manifest.json"));
    let status = parse_json_file(&dest.join("last_status.json"));
    for (label, val) in [("manifest.json", &manifest), ("last_status.json", &status)] {
        let obj = val.as_object().expect("json object");
        assert_eq!(
            obj.get("vanished_files").and_then(JsonValue::as_bool),
            Some(false),
            "{label} must record vanished_files: false, got {val:?}"
        );
        assert_eq!(
            obj.get("warnings").and_then(JsonValue::as_array).map(<[JsonValue]>::len),
            Some(0),
            "{label} must record empty warnings array, got {val:?}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn backup_rc24_succeeds_logs_redacted_warning_and_records_status() {
    let secret = synth_sk();
    let fake_err = format!(
        "file has vanished: \".system_generated/messages/undelivered/tmp-1\" token={secret}"
    );
    let (stdout, stderr, manifest, status) =
        run_rc24_with_stderr("rc24-warn", "rc24-warn-conv-0002", &fake_err);

    assert!(
        stdout.contains("WARN")
            && stdout.contains("24")
            && stdout.to_lowercase().contains("vanished"),
        "expected explicit rc=24 vanished warning on stdout, got:\n{stdout}"
    );
    assert!(
        !stdout.contains(&secret) && !stderr.contains(&secret),
        "raw secret leaked in output:\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("[REDACTED]"),
        "expected redacted stderr marker in warning:\n{stdout}"
    );

    for (label, val) in [("manifest.json", &manifest), ("last_status.json", &status)] {
        let obj = val.as_object().expect("json object");
        assert_eq!(
            obj.get("vanished_files").and_then(JsonValue::as_bool),
            Some(true),
            "{label} must record vanished_files: true, got {val:?}"
        );
        let warnings = obj
            .get("warnings")
            .and_then(JsonValue::as_array)
            .expect("warnings array");
        assert!(!warnings.is_empty(), "{label} warnings must be non-empty");
        for w in warnings {
            let ws = w.as_str().expect("warning string");
            assert!(ws.contains("24"), "{label} warning missing rc=24: {ws}");
            assert!(!ws.contains(&secret), "{label} warning leaked secret: {ws}");
        }
    }
}

#[test]
fn backup_rc24_redacts_embedded_kv_bearer_headers_pat_and_private_ips() {
    let sk = synth_sk();
    let aiza = synth_aiza();
    let pat = synth_gh_pat();
    let bearer = synth_bearer_b64();
    let kv_url = synth_generic("urlkey");
    let kv_path = synth_generic("pathkey");
    let kv_spaced = synth_generic("spaced");
    let kv_secret = synth_generic("sec");
    let kv_auth = synth_generic("authval");
    let kv_cookie = synth_generic("ckval");
    let kv_setcookie = synth_generic("sckval");
    let kv_apikey = synth_generic("akval");
    let kv_xapikey = synth_generic("xakval");

    let cases: Vec<(&str, String, Vec<String>, Vec<String>)> = vec![
        (
            "path-paren-url-embedded",
            format!(
                "path=\"/tmp/{sk}\" ({aiza}) https://example.invalid/x?api_key={kv_url}&ok=1 dir/token={kv_path}"
            ),
            vec![sk, aiza, kv_url, kv_path],
            vec!["ok=1".to_string()],
        ),
        (
            "spaced-kv-and-bearer",
            format!("token: {kv_spaced} secret: {kv_secret} \"Bearer {bearer}\""),
            vec![kv_spaced, kv_secret, bearer, "abc+def/".to_string()],
            vec![],
        ),
        (
            "headers-and-pat",
            format!(
                "authorization: {kv_auth} cookie: {kv_cookie} set-cookie: {kv_setcookie} api-key={kv_apikey} x-api-key: {kv_xapikey} {pat}"
            ),
            vec![
                kv_auth,
                kv_cookie,
                kv_setcookie,
                kv_apikey,
                kv_xapikey,
                pat,
            ],
            vec![],
        ),
        {
            let b_cred = synth_b64_cred();
            let bot_tok = synth_generic("bottok");
            let tok_val = synth_generic("tokval");
            let br_short = ["s", "h", "o", "r", "t"].concat();
            let msg = format!(
                "authorization: Basic {b_cred} authorization: Bot {bot_tok} authorization: Token {tok_val} authorization: Bearer {br_short} ok=1"
            );
            (
                "auth-two-token-schemes",
                msg,
                vec![b_cred, bot_tok, tok_val, br_short],
                vec!["Basic [REDACTED]".to_string(), "ok=1".to_string()],
            )
        },
        {
            let dig_user = synth_generic("diguser");
            let dig_resp = synth_generic("digresp");
            let aws_cred = synth_generic("awscred");
            let aws_sig = synth_generic("awssig");
            let msg = format!(
                "authorization: Digest username=\"{dig_user}\", response=\"{dig_resp}\" authorization: AWS4-HMAC-SHA256 Credential={aws_cred}, Signature={aws_sig} ok=1"
            );
            (
                "auth-multiparam-schemes",
                msg,
                vec![dig_user, dig_resp, aws_cred, aws_sig],
                vec!["Digest [REDACTED]".to_string(), "AWS4-HMAC-SHA256 [REDACTED]".to_string(), "ok=1".to_string()],
            )
        },
        {
            let ck1 = synth_generic("ck1");
            let ck2 = synth_generic("ck2");
            let ck3 = synth_generic("ck3");
            let sck = synth_generic("sck");
            let msg = format!(
                "cookie: a={ck1}; session={ck2}; theme={ck3} set-cookie: sid={sck}; Path=/ ok=1"
            );
            (
                "cookie-chain-vs-set-cookie",
                msg,
                vec![ck1, ck2, ck3, sck],
                vec!["Path=/".to_string(), "ok=1".to_string()],
            )
        },
        {
            let acc = synth_generic("acc");
            let cli = synth_generic("cli");
            let dbp = synth_generic("dbp");
            let auth_t = synth_generic("autht");
            let ref_t = synth_generic("reft");
            let msg = format!(
                "access_token={acc} client_secret={cli} db_password={dbp} auth_token={auth_t} refresh_token={ref_t} ok=1"
            );
            (
                "prefixed-kv-keys",
                msg,
                vec![acc, cli, dbp, auth_t, ref_t],
                vec!["ok=1".to_string()],
            )
        },
        {
            let ip10 = ["10", "1", "2", "3"].join(".");
            let ip172_lo = ["172", "16", "0", "5"].join(".");
            let ip172_hi = ["172", "31", "255", "254"].join(".");
            let ip192 = ["192", "168", "1", "50"].join(".");
            let ip100_lo = ["100", "64", "0", "1"].join(".");
            let ip100_hi = ["100", "127", "255", "254"].join(".");
            let bad_oct = ["10", "999", "1", "1"].join(".");
            let bad_five = ["10", "5", "6", "7", "8"].join(".");
            let msg = format!(
                "priv={ip10},{ip172_lo},{ip172_hi},{ip192},{ip100_lo},{ip100_hi} pub=8.8.8.8,172.32.0.1,172.15.0.1,100.63.0.1,100.128.0.1 bad={bad_oct},{bad_five} word=disk-1234567890123456789"
            );
            (
                "private-cgnat-ipv4-and-negatives",
                msg,
                vec![ip10, ip172_lo, ip172_hi, ip192, ip100_lo, ip100_hi],
                vec![
                    "8.8.8.8".to_string(),
                    "172.32.0.1".to_string(),
                    "172.15.0.1".to_string(),
                    "100.63.0.1".to_string(),
                    "100.128.0.1".to_string(),
                    bad_oct,
                    bad_five,
                    "disk-1234567890123456789".to_string(),
                ],
            )
        },
    ];

    for (idx, (tag, fake_err, must_hide, must_keep)) in cases.into_iter().enumerate() {
        let (stdout, stderr, manifest, status) =
            run_rc24_with_stderr(tag, &format!("rc24-red-{idx}"), &fake_err);
        let warning_m = manifest.as_object().unwrap()["warnings"].as_array().unwrap()[0]
            .as_str()
            .unwrap()
            .to_string();
        let warning_s = status.as_object().unwrap()["warnings"].as_array().unwrap()[0]
            .as_str()
            .unwrap()
            .to_string();
        for needle in &must_hide {
            assert!(
                !stdout.contains(needle)
                    && !stderr.contains(needle)
                    && !warning_m.contains(needle)
                    && !warning_s.contains(needle),
                "case {tag} leaked sensitive value {needle:?} in warning={warning_m:?}"
            );
        }
        assert!(
            warning_m.contains("[REDACTED]"),
            "case {tag} missing [REDACTED] in warning={warning_m:?}"
        );
        for keep in &must_keep {
            assert!(
                warning_m.contains(keep),
                "case {tag} falsely redacted/dropped {keep:?} in warning={warning_m:?}"
            );
        }
    }
}

#[test]
fn backup_rc24_redacts_before_utf8_240_char_truncation() {
    let secret = synth_sk_short();
    let pad_utf8: String = std::iter::repeat_n('語', 260).collect();
    let (_, _, manifest_u, _) =
        run_rc24_with_stderr("utf8-trunc", "rc24-utf8-conv", &pad_utf8);
    let warn_u = manifest_u.as_object().unwrap()["warnings"].as_array().unwrap()[0]
        .as_str()
        .unwrap();
    let prefix_u = "rsync rc=24 (vanished source files) for ";
    let body_u = warn_u
        .split_once(": ")
        .map(|(_, b)| b)
        .expect("warning must contain stderr summary");
    assert!(warn_u.starts_with(prefix_u));
    assert!(
        body_u.chars().count() <= 240 && body_u.ends_with("..."),
        "UTF-8 summary must truncate cleanly at <=240 chars with ellipsis, got len={} body={body_u:?}",
        body_u.chars().count()
    );

    // Secret starts at char 230, crossing char 239 boundary.
    let pad_cross: String = std::iter::repeat_n('a', 229).collect();
    let cross_err = format!("{pad_cross} {secret}");
    let partial_prefix = &secret[..8];
    let (stdout_c, _, manifest_c, status_c) =
        run_rc24_with_stderr("cross-239", "rc24-cross-conv", &cross_err);
    let warn_c = manifest_c.as_object().unwrap()["warnings"].as_array().unwrap()[0]
        .as_str()
        .unwrap();
    let warn_s = status_c.as_object().unwrap()["warnings"].as_array().unwrap()[0]
        .as_str()
        .unwrap();
    for text in [stdout_c.as_str(), warn_c, warn_s] {
        assert!(
            !text.contains(&secret) && !text.contains(partial_prefix),
            "secret crossing char 239 leaked prefix {partial_prefix:?} in {text:?}"
        );
        assert!(
            text.contains("[REDACTED]"),
            "expected [REDACTED] marker for secret crossing char 239 in {text:?}"
        );
    }
}

#[test]
fn backup_non_24_rsync_errors_still_fail_hard() {
    for rc in ["23", "1", "12"] {
        let root = temp_dir(&format!("fail-rc{rc}"));
        let home = root.join("home");
        let dest = root.join("dest");
        let shim_dir = root.join("bin");
        let conv_id = "rc24-fail-conv-0003";
        create_source_tree(&home, conv_id);
        write_fake_rsync_shim(&shim_dir);

        let fake_err = format!("rsync error: simulated failure (code {rc})");
        let out = backup_cmd(&home, Some(&shim_dir))
            .args([
                "--conv-id",
                conv_id,
                "--dest",
                dest.to_str().unwrap(),
                "--no-remote",
            ])
            .env("FAKE_RSYNC_MATCH", format!("/brain/{conv_id}"))
            .env("FAKE_RSYNC_RC", rc)
            .env("FAKE_RSYNC_STDERR", &fake_err)
            .output()
            .expect("run chief-context-backup");

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "rsync rc={rc} MUST fail hard:\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(
            stderr.contains(&format!("rsync failed ({rc})")),
            "expected error mentioning rc={rc}, got stderr={stderr}"
        );
        assert!(
            !dest.join("latest").exists(),
            "failed backup rc={rc} must not publish latest symlink"
        );
        let leftover: Vec<_> = fs::read_dir(dest.join("snapshots"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
            .collect();
        assert!(
            leftover.is_empty(),
            "failed backup rc={rc} leaked staging dir: {leftover:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn restore_still_fails_hard_on_rsync_rc24() {
    let root = temp_dir("restore-rc24");
    let home = root.join("home");
    let dest = root.join("dest");
    let target_root = root.join("restore-target");
    let shim_dir = root.join("bin");
    let conv_id = "rc24-restore-conv-0004";
    create_source_tree(&home, conv_id);
    write_fake_rsync_shim(&shim_dir);

    let bak = backup_cmd(&home, Some(&shim_dir))
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .env("FAKE_RSYNC_RC", "0")
        .output()
        .expect("seed backup");
    assert!(
        bak.status.success(),
        "seed backup failed: {}",
        String::from_utf8_lossy(&bak.stderr)
    );

    let rst = backup_cmd(&home, Some(&shim_dir))
        .args([
            "--dest",
            dest.to_str().unwrap(),
            "--restore",
            "latest",
            "--target-root",
            target_root.to_str().unwrap(),
        ])
        .env("FAKE_RSYNC_MATCH", target_root.to_str().unwrap())
        .env("FAKE_RSYNC_RC", "24")
        .env("FAKE_RSYNC_STDERR", "vanished file in snapshot")
        .output()
        .expect("run restore");
    let stderr = String::from_utf8_lossy(&rst.stderr);
    assert!(
        !rst.status.success(),
        "restore must still fail hard on rsync rc=24, stderr={stderr}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn real_rsync_excludes_only_root_undelivered_dir() {
    let has_rsync = Command::new("rsync")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_rsync {
        return;
    }

    let root = temp_dir("real-rsync");
    let home = root.join("home");
    let dest = root.join("dest");
    let conv_id = "rc24-real-conv-0005";
    create_source_tree(&home, conv_id);

    let out = backup_cmd(&home, None)
        .args([
            "--conv-id",
            conv_id,
            "--dest",
            dest.to_str().unwrap(),
            "--no-remote",
        ])
        .output()
        .expect("run chief-context-backup with real rsync");
    assert!(
        out.status.success(),
        "real rsync backup failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let snap_brain = dest.join("latest/brain").join(conv_id);
    assert!(
        !snap_brain.join(".system_generated/messages/undelivered").exists(),
        "ephemeral .system_generated/messages/undelivered/ must be excluded"
    );
    assert!(
        snap_brain.join(".system_generated/messages/history.jsonl").is_file(),
        "message history file must be preserved"
    );
    assert!(
        snap_brain.join(".system_generated/messages/delivered/done.json").is_file(),
        "delivered message files must be preserved"
    );
    assert!(
        snap_brain.join(".system_generated/logs/transcript.jsonl").is_file(),
        "transcript.jsonl must be preserved"
    );
    assert!(
        snap_brain
            .join("artifacts/.system_generated/messages/undelivered/keep.json")
            .is_file(),
        "nested non-root undelivered path must be preserved"
    );
    assert!(
        dest.join("latest/db").join(format!("{conv_id}.db")).is_file(),
        "conversation DB must be preserved"
    );
    assert!(
        dest.join("latest/assistant/MEMORY.md").is_file(),
        "assistant MEMORY.md must be preserved"
    );
    let _ = fs::remove_dir_all(&root);
}
