use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-hub-w2b-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn write_quota_cache_does_not_clobber_predictable_tmp_symlink() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = temp_dir("quota-cache-sym");
    let state_dir = home.join(".local/state/tmux-ai");
    fs::create_dir_all(&state_dir).unwrap();
    let decoy = home.join("decoy.txt");
    fs::write(&decoy, "decoy").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

    let predictable_tmp = state_dir.join(format!(".agy-usage-cache-{}", std::process::id()));
    symlink(&decoy, &predictable_tmp).unwrap();

    // Test via the library function with HOME set to temp dir (serialized test bin).
    let raw = "Gemini Five Hour 20% remaining\nGemini Weekly 80% remaining\n";
    let old_home = std::env::var_os("HOME");
    unsafe { std::env::set_var("HOME", &home); }
    pure_hub::views::write_quota_cache(raw);
    match old_home {
        Some(h) => unsafe { std::env::set_var("HOME", h); },
        None => unsafe { std::env::remove_var("HOME"); },
    }

    let decoy_body = fs::read_to_string(&decoy).unwrap();
    let decoy_mode = fs::metadata(&decoy).unwrap().permissions().mode() & 0o777;
    let cache = state_dir.join("agy-usage-cache.txt");
    let cache_mode = fs::metadata(&cache).unwrap().permissions().mode() & 0o777;
    let _ = fs::remove_dir_all(&home);

    assert_eq!(decoy_body, "decoy", "predictable quota cache temp symlink was clobbered");
    assert_eq!(decoy_mode, 0o644, "decoy mode was altered");
    assert_eq!(cache_mode, 0o600);
}

#[cfg(unix)]
#[test]
fn cmd_memory_uses_private_0600_non_predictable_temp_file() {
    use std::os::unix::fs::PermissionsExt;

    let home = temp_dir("cmd-memory");
    let mem_dir = home.join(".local/state/assistant");
    fs::create_dir_all(&mem_dir).unwrap();
    fs::write(mem_dir.join("MEMORY.md"), "SECRET_MEMORY_TOKEN_123\n").unwrap();

    let fake_bin = home.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let report = home.join("pager-report.txt");
    let fake_bat = fake_bin.join("batcat");
    fs::write(
        &fake_bat,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\npython3 -c 'import os,stat,sys; p=sys.argv[1]; print(f\"{{stat.S_IMODE(os.lstat(p).st_mode):o}} {{p}}\")' \"$last\" > '{}'\n",
            report.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_bat, fs::Permissions::from_mode(0o755)).unwrap();

    let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
    let py = format!(
        concat!(
            "import os, pty, select, subprocess\n",
            "env = dict(os.environ)\n",
            "env['HOME'] = {home:?}\n",
            "env['PATH'] = {path:?} + ':/usr/bin:/bin'\n",
            "m, s = pty.openpty()\n",
            "p = subprocess.Popen([{bin:?}, '--memory'], stdin=s, stdout=s, stderr=s, env=env)\n",
            "os.close(s)\n",
            "while True:\n",
            "    r, _, _ = select.select([m], [], [], 5.0)\n",
            "    if not r:\n",
            "        break\n",
            "    try:\n",
            "        if not os.read(m, 4096):\n",
            "            break\n",
            "    except OSError:\n",
            "        break\n",
            "os.close(m)\n",
            "p.wait(timeout=5)\n",
        ),
        home = home.to_string_lossy(),
        path = fake_bin.to_string_lossy(),
        bin = hub_bin,
    );
    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run pty harness");
    let rep = fs::read_to_string(&report).unwrap_or_default();
    let parts: Vec<&str> = rep.trim().splitn(2, ' ').collect();
    let mode_s = parts.first().copied().unwrap_or("");
    let path_s = parts.get(1).copied().unwrap_or("");
    let still_exists = !path_s.is_empty() && PathBuf::from(path_s).exists();
    let _ = fs::remove_dir_all(&home);

    assert!(out.status.success(), "pty harness failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(mode_s, "600", "temp memory file must be 0600, got report={rep:?}");
    assert!(
        !path_s.starts_with("/tmp/pure-hub-mem-"),
        "temp memory file must not use predictable /tmp/pure-hub-mem-<pid>.md, got {path_s:?}"
    );
    assert!(!still_exists, "temp memory file must be removed after pager exits");
}
