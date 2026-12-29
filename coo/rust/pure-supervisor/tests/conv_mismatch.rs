use pure_supervisor::{
    leaf_agent_conv_id, parse_conv_id_from_cmdline, read_pinned_conv_id,
    should_skip_auto_arm_for_conv_mismatch,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const PIN_A: &str = "fd9b16a7-d71c-42ac-b419-2d18bb4309f3";
const CONV_B: &str = "2ba5b909-1111-4222-8333-444455556666";

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-supervisor-conv-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_proc_node(
    proc_root: &std::path::Path,
    pid: u32,
    children: &[u32],
    cmdline: &[u8],
    starttime: u64,
) {
    let task_dir = proc_root.join(format!("{pid}/task/{pid}"));
    fs::create_dir_all(&task_dir).unwrap();
    let ch = children
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    fs::write(task_dir.join("children"), ch).unwrap();
    fs::write(proc_root.join(format!("{pid}/cmdline")), cmdline).unwrap();
    // Format matching /proc/<pid>/stat where field index 19 after ')' is starttime.
    let mut fields = vec!["S".to_string()];
    fields.extend(std::iter::repeat_n("0".to_string(), 18));
    fields.push(starttime.to_string());
    fs::write(
        proc_root.join(format!("{pid}/stat")),
        format!("{pid} (proc) {}", fields.join(" ")),
    )
    .unwrap();
}

#[test]
fn read_pinned_conv_id_validates_format_and_missing() {
    let dir = temp_dir("pin");
    assert_eq!(read_pinned_conv_id(&dir.join("missing")), None);

    let good = dir.join("good");
    fs::write(&good, format!("  {PIN_A}  \n# ignored second line\n")).unwrap();
    assert_eq!(read_pinned_conv_id(&good).as_deref(), Some(PIN_A));

    let alnum = dir.join("alnum");
    fs::write(&alnum, "conv_1234-ABCD\n").unwrap();
    assert_eq!(read_pinned_conv_id(&alnum).as_deref(), Some("conv_1234-ABCD"));

    let empty = dir.join("empty");
    fs::write(&empty, "   \n").unwrap();
    assert_eq!(read_pinned_conv_id(&empty), None);

    let short = dir.join("short");
    fs::write(&short, "abc1234\n").unwrap();
    assert_eq!(read_pinned_conv_id(&short), None);

    let long = dir.join("long");
    fs::write(&long, "a".repeat(129)).unwrap();
    assert_eq!(read_pinned_conv_id(&long), None);

    let bad = dir.join("bad");
    fs::write(&bad, "../secret-id-1234\n").unwrap();
    assert_eq!(read_pinned_conv_id(&bad), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_conv_id_from_cmdline_handles_both_forms_and_rejects_invalid() {
    let sep = format!("/usr/local/bin/agy\0--managed\0--conversation\0{PIN_A}\0");
    assert_eq!(
        parse_conv_id_from_cmdline(sep.as_bytes()).as_deref(),
        Some(PIN_A)
    );

    let eq = format!("/usr/local/bin/agy-safe\0--conversation={CONV_B}\0--managed\0");
    assert_eq!(
        parse_conv_id_from_cmdline(eq.as_bytes()).as_deref(),
        Some(CONV_B)
    );

    assert_eq!(
        parse_conv_id_from_cmdline(b"/usr/local/bin/agy\0--continue\0"),
        None
    );
    assert_eq!(
        parse_conv_id_from_cmdline(b"/usr/local/bin/agy\0--conversation\0"),
        None
    );
    assert_eq!(
        parse_conv_id_from_cmdline(format!("/usr/local/bin/agy\0--conversation\0\0{PIN_A}\0").as_bytes()),
        None
    );
    assert_eq!(
        parse_conv_id_from_cmdline(b"/usr/local/bin/agy\0--conversation\0bad/id-12345\0"),
        None
    );
    assert_eq!(
        parse_conv_id_from_cmdline(b"/usr/local/bin/agy\0--conversation=short\0"),
        None
    );
    assert_eq!(
        parse_conv_id_from_cmdline(format!("/usr/local/bin/agy\0--conversation-id={PIN_A}\0").as_bytes()),
        None
    );
    assert_eq!(
        parse_conv_id_from_cmdline(format!("/usr/local/bin/agy\0--\0--conversation\0{PIN_A}\0").as_bytes()),
        None
    );
}

#[test]
fn leaf_agent_conv_id_prefers_leaf_and_handles_agy_safe_fallback() {
    let proc_root = temp_dir("tree");
    write_proc_node(
        &proc_root,
        10,
        &[20],
        b"/usr/local/bin/chief-guard\0--continue\0",
        100,
    );
    write_proc_node(
        &proc_root,
        20,
        &[30],
        format!("/usr/local/bin/agy-safe\0--managed\0--conversation\0{PIN_A}\0").as_bytes(),
        200,
    );
    write_proc_node(
        &proc_root,
        30,
        &[],
        format!("/usr/local/bin/agy\0--dangerously-skip-permissions\0--conversation\0{CONV_B}\0")
            .as_bytes(),
        300,
    );
    assert_eq!(leaf_agent_conv_id(&proc_root, 10).as_deref(), Some(CONV_B));

    // When leaf agy runs --continue, fall back to agy-safe carrying --conversation.
    write_proc_node(
        &proc_root,
        30,
        &[],
        b"/usr/local/bin/agy\0--continue\0",
        300,
    );
    assert_eq!(leaf_agent_conv_id(&proc_root, 10).as_deref(), Some(PIN_A));

    // When neither carries --conversation, return None.
    write_proc_node(
        &proc_root,
        20,
        &[30],
        b"/usr/local/bin/agy-safe\0--managed\0--continue\0",
        200,
    );
    assert_eq!(leaf_agent_conv_id(&proc_root, 10), None);

    let _ = fs::remove_dir_all(&proc_root);
}

#[test]
fn leaf_agent_conv_id_ignores_shell_wrappers_non_agy_and_cycles() {
    let proc_root = temp_dir("cycle");
    // Cyclic graph: 100 -> 101 -> 100, plus wrapper 102 and non-agy 103 and valid agy 104.
    write_proc_node(
        &proc_root,
        100,
        &[101, 102, 103, 104],
        b"/usr/local/bin/chief-guard\0--continue\0",
        10,
    );
    write_proc_node(&proc_root, 101, &[100], b"bash\0", 20);
    write_proc_node(
        &proc_root,
        102,
        &[],
        format!("bash\0-c\0agy --conversation {PIN_A}\0").as_bytes(),
        30,
    );
    write_proc_node(
        &proc_root,
        103,
        &[],
        format!("/usr/bin/python3\0helper.py\0--conversation\0{PIN_A}\0").as_bytes(),
        40,
    );
    write_proc_node(
        &proc_root,
        104,
        &[],
        format!("/usr/local/bin/agy\0--conversation={CONV_B}\0").as_bytes(),
        50,
    );
    assert_eq!(leaf_agent_conv_id(&proc_root, 100).as_deref(), Some(CONV_B));

    // Pure cycle with no agy must terminate and return None.
    let pure_cycle = temp_dir("pure-cycle");
    write_proc_node(&pure_cycle, 1, &[2], b"sh\0", 1);
    write_proc_node(&pure_cycle, 2, &[1], b"sh\0", 2);
    assert_eq!(leaf_agent_conv_id(&pure_cycle, 1), None);

    let _ = fs::remove_dir_all(&proc_root);
    let _ = fs::remove_dir_all(&pure_cycle);
}

#[test]
fn should_skip_auto_arm_only_when_both_present_and_different() {
    assert!(should_skip_auto_arm_for_conv_mismatch(
        Some(PIN_A),
        Some(CONV_B)
    ));
    assert!(!should_skip_auto_arm_for_conv_mismatch(
        Some(PIN_A),
        Some(PIN_A)
    ));
    assert!(!should_skip_auto_arm_for_conv_mismatch(None, Some(CONV_B)));
    assert!(!should_skip_auto_arm_for_conv_mismatch(Some(PIN_A), None));
    assert!(!should_skip_auto_arm_for_conv_mismatch(None, None));
}

#[test]
fn supervisor_binaries_guard_auto_arm_before_cooldown_and_send_keys() {
    for rel in ["src/bin/chief-core.rs", "src/bin/chief-watchdog.rs"] {
        let src = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for needle in [
            "read_pinned_conv_id",
            "leaf_agent_conv_id",
            "should_skip_auto_arm_for_conv_mismatch",
            "chief-conversation-id",
            "SKIP auto-arm: conv_mismatch",
        ] {
            assert!(src.contains(needle), "{rel} missing {needle}");
        }
        assert!(
            !src.contains("\"/home/"),
            "{rel} must not hardcode a /home/ user path"
        );
        let guard_pos = src
            .find("should_skip_auto_arm_for_conv_mismatch(")
            .unwrap_or_else(|| panic!("{rel} missing guard call"));
        let claim_pos = src
            .find("try_claim_auto_arm_cooldown(")
            .unwrap_or_else(|| panic!("{rel} missing cooldown claim"));
        let send_pos = src
            .find("\"send-keys\"")
            .unwrap_or_else(|| panic!("{rel} missing send-keys"));
        assert!(
            guard_pos < claim_pos && guard_pos < send_pos,
            "{rel} must check conv_mismatch before claiming cooldown or sending keys"
        );
    }
}
