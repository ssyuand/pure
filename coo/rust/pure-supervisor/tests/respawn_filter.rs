use pure_supervisor::{find_leaf_agent_pid, leaf_agent_conv_id};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PIN_A: &str = "fd9b16a7-d71c-42ac-b419-2d18bb4309f3";
const CONV_B: &str = "2ba5b909-1111-4222-8333-444455556666";
const CONV_C: &str = "3cb6c010-2222-4333-8444-555566667777";

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-supervisor-respawn-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_proc_node(proc_root: &Path, pid: u32, children: &[u32], cmdline: &[u8], starttime: u64) {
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
fn find_leaf_agent_pid_ignores_non_interactive_agy_subcommands_and_flags() {
    let non_interactive: &[&[u8]] = &[
        b"/usr/local/bin/agy\0usage\0",
        b"/usr/local/bin/agy\0help\0",
        b"/usr/local/bin/agy\0version\0",
        b"/usr/local/bin/agy\0mcp\0list\0",
        b"/usr/local/bin/agy\0remote-control\0",
        b"/usr/local/bin/agy\0plugin\0list\0",
        b"/usr/local/bin/agy\0server\0",
        b"/usr/local/bin/agy\0acp\0",
        b"/usr/local/bin/agy\0--print\0hello\0",
        b"/usr/local/bin/agy\0-p\0hello\0",
        b"/usr/local/bin/agy\0--print=json\0hello\0",
        b"/usr/local/bin/agy\0--help\0",
        b"/usr/local/bin/agy\0-h\0",
        b"/usr/local/bin/agy\0--version\0",
        b"/usr/local/bin/agy\0-v\0",
        b"/usr/local/bin/agy\0-V\0",
        b"/usr/local/bin/agy\0--verbose\0usage\0",
        b"/usr/bin/node\0/usr/local/bin/agy\0usage\0",
    ];

    for (idx, cmd) in non_interactive.iter().enumerate() {
        let proc_root = temp_dir(&format!("ni-{idx}"));
        write_proc_node(
            &proc_root,
            10,
            &[20, 90],
            b"/usr/local/bin/chief-guard\0--continue\0",
            100,
        );
        write_proc_node(
            &proc_root,
            20,
            &[30, 91],
            b"/usr/local/bin/agy-safe\0--managed\0--continue\0",
            200,
        );
        write_proc_node(
            &proc_root,
            30,
            &[],
            b"/usr/local/bin/agy\0--continue\0",
            300,
        );
        // Newer transient non-interactive agy at depth 1 (shallower than depth 2) and depth 2.
        write_proc_node(&proc_root, 90, &[], cmd, 900);
        write_proc_node(&proc_root, 91, &[], cmd, 950);

        let found = find_leaf_agent_pid(&proc_root, 10, "agy");
        let _ = fs::remove_dir_all(&proc_root);
        assert_eq!(
            found,
            Some(30),
            "non-interactive cmd {:?} hijacked find_leaf_agent_pid",
            String::from_utf8_lossy(cmd)
        );
    }

    // Only non-interactive agy present -> None.
    let only_ni = temp_dir("only-ni");
    write_proc_node(&only_ni, 10, &[90], b"/usr/local/bin/chief-guard\0", 100);
    write_proc_node(&only_ni, 90, &[], b"/usr/local/bin/agy\0usage\0", 200);
    let found_none = find_leaf_agent_pid(&only_ni, 10, "agy");
    let _ = fs::remove_dir_all(&only_ni);
    assert_eq!(found_none, None);

    // Tokens after `--` terminator and values of flags like `--conversation` must NOT be excluded.
    let edge = temp_dir("edge-interactive");
    write_proc_node(&edge, 10, &[20], b"/usr/local/bin/chief-guard\0", 100);
    write_proc_node(&edge, 20, &[], b"/usr/local/bin/agy\0--\0--print\0", 200);
    assert_eq!(find_leaf_agent_pid(&edge, 10, "agy"), Some(20));

    write_proc_node(&edge, 20, &[], b"/usr/local/bin/agy\0--\0usage\0", 200);
    assert_eq!(find_leaf_agent_pid(&edge, 10, "agy"), Some(20));

    write_proc_node(
        &edge,
        20,
        &[],
        b"/usr/local/bin/agy\0--conversation\0usage\0--continue\0",
        200,
    );
    assert_eq!(find_leaf_agent_pid(&edge, 10, "agy"), Some(20));
    let _ = fs::remove_dir_all(&edge);
}

#[test]
fn find_leaf_agent_pid_prefers_shallowest_interactive_agy_and_tracks_same_depth_respawn() {
    let proc_root = temp_dir("nested");
    // pane(10) -> agy-safe(20) -> interactive agy(30) -> subshell(40) -> nested agy(50)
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
        b"/usr/local/bin/agy-safe\0--managed\0--continue\0",
        200,
    );
    write_proc_node(
        &proc_root,
        30,
        &[40],
        b"/usr/local/bin/agy\0--continue\0",
        300,
    );
    write_proc_node(
        &proc_root,
        40,
        &[50],
        b"bash\0-c\0/usr/local/bin/agy --continue\0",
        400,
    );
    write_proc_node(
        &proc_root,
        50,
        &[],
        b"/usr/local/bin/agy\0--continue\0",
        500,
    );
    assert_eq!(
        find_leaf_agent_pid(&proc_root, 10, "agy"),
        Some(30),
        "nested agy spawned by interactive agy must not hijack last_agent_pid"
    );

    // Direct child interactive agy(35) under interactive agy(30) must also be ignored.
    write_proc_node(
        &proc_root,
        30,
        &[35],
        b"/usr/local/bin/agy\0--continue\0",
        300,
    );
    write_proc_node(
        &proc_root,
        35,
        &[],
        b"/usr/local/bin/agy\0--continue\0",
        350,
    );
    assert_eq!(
        find_leaf_agent_pid(&proc_root, 10, "agy"),
        Some(30),
        "direct child agy of interactive agy must not hijack last_agent_pid"
    );

    // Real respawn: sibling interactive agy(31) at same depth with newer starttime wins.
    write_proc_node(
        &proc_root,
        20,
        &[30, 31],
        b"/usr/local/bin/agy-safe\0--managed\0--continue\0",
        200,
    );
    write_proc_node(
        &proc_root,
        31,
        &[],
        b"/usr/local/bin/agy\0--continue\0",
        600,
    );
    assert_eq!(
        find_leaf_agent_pid(&proc_root, 10, "agy"),
        Some(31),
        "newer sibling interactive agy at same depth must replace old pid on respawn"
    );

    let _ = fs::remove_dir_all(&proc_root);
}

#[test]
fn leaf_agent_conv_id_ignores_non_interactive_and_nested_agy() {
    let proc_root = temp_dir("conv-filter");
    // agy-safe(20, PIN_A) -> agy(30, --continue) -> bash(40) -> agy(50, CONV_B)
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
        &[40],
        b"/usr/local/bin/agy\0--continue\0",
        300,
    );
    write_proc_node(&proc_root, 40, &[50], b"bash\0", 400);
    write_proc_node(
        &proc_root,
        50,
        &[],
        format!("/usr/local/bin/agy\0--conversation\0{CONV_B}\0").as_bytes(),
        500,
    );
    assert_eq!(
        leaf_agent_conv_id(&proc_root, 10).as_deref(),
        Some(PIN_A),
        "nested agy under --continue must not override parent agy-safe conv id"
    );

    // Interactive agy(30, CONV_B) -> nested agy(50, CONV_C): must return CONV_B.
    write_proc_node(
        &proc_root,
        30,
        &[40],
        format!("/usr/local/bin/agy\0--conversation\0{CONV_B}\0").as_bytes(),
        300,
    );
    write_proc_node(
        &proc_root,
        50,
        &[],
        format!("/usr/local/bin/agy\0--conversation\0{CONV_C}\0").as_bytes(),
        500,
    );
    assert_eq!(
        leaf_agent_conv_id(&proc_root, 10).as_deref(),
        Some(CONV_B),
        "nested agy must not override ancestor interactive agy conv id"
    );

    // Transient non-interactive agy usage with --conversation must be ignored.
    write_proc_node(
        &proc_root,
        20,
        &[30, 90],
        format!("/usr/local/bin/agy-safe\0--managed\0--conversation\0{PIN_A}\0").as_bytes(),
        200,
    );
    write_proc_node(
        &proc_root,
        30,
        &[],
        b"/usr/local/bin/agy\0--continue\0",
        300,
    );
    write_proc_node(
        &proc_root,
        90,
        &[],
        format!("/usr/local/bin/agy\0usage\0--conversation\0{CONV_C}\0").as_bytes(),
        900,
    );
    assert_eq!(
        leaf_agent_conv_id(&proc_root, 10).as_deref(),
        Some(PIN_A),
        "non-interactive agy usage must not override agy-safe conv id"
    );

    // Same-depth respawn: newer sibling interactive agy wins.
    write_proc_node(
        &proc_root,
        20,
        &[30, 31],
        format!("/usr/local/bin/agy-safe\0--managed\0--conversation\0{PIN_A}\0").as_bytes(),
        200,
    );
    write_proc_node(
        &proc_root,
        30,
        &[],
        format!("/usr/local/bin/agy\0--conversation\0{CONV_B}\0").as_bytes(),
        300,
    );
    write_proc_node(
        &proc_root,
        31,
        &[],
        format!("/usr/local/bin/agy\0--conversation\0{CONV_C}\0").as_bytes(),
        600,
    );
    assert_eq!(
        leaf_agent_conv_id(&proc_root, 10).as_deref(),
        Some(CONV_C),
        "newer sibling interactive agy must win on same-depth respawn"
    );

    let _ = fs::remove_dir_all(&proc_root);
}

#[test]
fn supervisor_mismatch_log_clarifies_cutover_and_deduplicates_in_core() {
    let expected =
        "SKIP auto-arm: conv_mismatch pinned={} active={} (pane awaits cutover; auto-arm paused)";
    for rel in ["src/bin/chief-core.rs", "src/bin/chief-watchdog.rs"] {
        let src = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(
            src.contains(expected),
            "{rel} must emit clarified cutover mismatch log: {expected}"
        );
        assert!(
            src.contains("should_skip_auto_arm_for_conv_mismatch("),
            "{rel} must keep conv_mismatch guard active"
        );
    }

    let core_src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/chief-core.rs"),
    )
    .expect("read chief-core.rs");
    assert!(
        core_src.contains("600"),
        "chief-core.rs must deduplicate identical mismatch logs for 10 minutes (600s)"
    );
    assert!(
        core_src.contains("last_mismatch_log"),
        "chief-core.rs must track last (pinned, active) mismatch log entry"
    );
}
