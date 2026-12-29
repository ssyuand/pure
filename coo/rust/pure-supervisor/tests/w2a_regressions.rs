use pure_supervisor::find_leaf_agent_pid;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_proc(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-supervisor-w2a-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn find_leaf_agent_pid_handles_truncated_stat_ending_with_paren() {
    let proc_root = temp_proc("stat");
    let root_task = proc_root.join("100/task/100");
    let child_dir = proc_root.join("101");
    fs::create_dir_all(&root_task).unwrap();
    fs::create_dir_all(&child_dir).unwrap();
    fs::write(root_task.join("children"), "101").unwrap();
    fs::write(child_dir.join("cmdline"), b"/usr/bin/agy\0--print\0hi\0").unwrap();
    // Truncated stat right after closing ')' (len == rp + 1).
    fs::write(child_dir.join("stat"), "101 (agy)").unwrap();

    let found = find_leaf_agent_pid(&proc_root, 100, "agy");
    let _ = fs::remove_dir_all(&proc_root);
    assert_eq!(found, Some(101));
}
