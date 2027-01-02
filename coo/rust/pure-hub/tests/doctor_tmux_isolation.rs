#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pure-hub-doc-iso-{label}-{}-{nanos}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn short_tmux_tmpdir() -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from("/tmp").join(format!("ph-doc-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct TmuxTmpdirGuard(PathBuf);
    impl Drop for TmuxTmpdirGuard {
        fn drop(&mut self) {
            for extra in [&[][..], &["-L", "chief"][..]] {
                let mut cmd = Command::new("tmux");
                cmd.env_remove("TMUX")
                    .env_remove("TMUX_PANE")
                    .env("TMUX_TMPDIR", &self.0)
                    .args(extra)
                    .arg("kill-server")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let _ = cmd.status();
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_fake_tmux(bin_dir: &Path) -> PathBuf {
        let path = bin_dir.join("tmux");
        let script = r##"#!/usr/bin/env python3
import json, os, pathlib, select, sys, termios, time, tty

state_dir = pathlib.Path(os.environ["FAKE_TMUX_STATE"])
mode = os.environ.get("FAKE_TMUX_MODE", "healthy")
args = sys.argv[1:]
tmux_env = os.environ.get("TMUX", "")
pane_env = os.environ.get("TMUX_PANE", "")

with open(state_dir / "calls.jsonl", "a", encoding="utf-8") as f:
    f.write(json.dumps({"tmux": tmux_env, "tmux_pane": pane_env, "args": args}) + "\n")

if args == ["-V"]:
    print("tmux 3.6")
    sys.exit(0)

# Determine effective server socket: -L <name> wins over inherited TMUX, else default.
target = "default"
cmd_args = list(args)
if len(cmd_args) >= 2 and cmd_args[0] == "-L":
    target = cmd_args[1]
    cmd_args = cmd_args[2:]
elif tmux_env:
    sock_path = tmux_env.split(",", 1)[0]
    target = pathlib.Path(sock_path).name or "chief"

if not cmd_args:
    sys.exit(1)

sub = cmd_args[0]

def chief_root_keys():
    return "\n".join([
        "bind-key -T root MouseDown1Pane select-pane -t =",
        "bind-key -T root MouseDown2Pane select-pane -t =",
        "bind-key -T root MouseDrag1Pane copy-mode -M",
        "bind-key -T root WheelUpPane copy-mode -e",
        "bind-key -T root DoubleClick1Pane select-pane -t =",
        "bind-key -T root TripleClick1Pane select-pane -t =",
        "bind-key -T root C-c display-message protected",
        "bind-key -T root M-a detach-client",
        "bind-key -T root M-A detach-client",
        "bind-key -T root M-S-a detach-client",
        "bind-key -T root M-u run-shell urls",
        "bind-key -T root M-U run-shell urls",
    ])

def workspace_root_keys(drifted=False):
    lines = [
        "bind-key -T root MouseDown1Pane select-pane -t =",
        "bind-key -T root MouseDrag1Pane copy-mode -M",
        "bind-key -T root WheelUpPane copy-mode -e",
        "bind-key -T root MouseDown1StatusLeft run-shell chief",
        "bind-key -T root MouseDown1StatusRight run-shell jump",
    ]
    if not drifted:
        lines.append("bind-key -T root MouseDown1Status switch-client -t =")
    hotkeys = [
        "M-s", "M-S", "M-u", "M-U", "M-a", "M-A", "C-c",
        "M-1", "M-2", "M-3", "M-4", "M-5", "M-6", "M-7", "M-8", "M-9",
    ]
    limit = 10 if drifted else len(hotkeys)
    for k in hotkeys[:limit]:
        lines.append(f"bind-key -T root {k} select-window")
    return "\n".join(lines)

if target == "default" and mode == "workspace_offline":
    sys.exit(1)

if sub == "info":
    sys.exit(0)

if sub == "source-file":
    (state_dir / f"sourced_{target}.txt").write_text(" ".join(cmd_args[1:]) + "\n", encoding="utf-8")
    sys.exit(0)

if sub in ("set", "set-option", "refresh-client"):
    sys.exit(0)

if sub == "show-options":
    if cmd_args[1:] == ["-gqv", "mouse"]:
        print("on")
        sys.exit(0)
    if cmd_args[1:] == ["-gqv", "@sys_tf_init"]:
        print("1" if target == "default" else "")
        sys.exit(0)
    if cmd_args[1:] == ["-gs", "terminal-features"]:
        for i in range(7):
            print(f"terminal-features[{i}] xterm*:RGB")
        sys.exit(0)
    if cmd_args[1:] == ["-gqv", "status-position"]:
        print("top")
        sys.exit(0)
    if cmd_args[1:] == ["-gqv", "status-format[0]"]:
        print("#[align=left]tab")
        sys.exit(0)
    sys.exit(0)

if sub == "list-clients":
    if target == "chief":
        print("/dev/pts/2|tmux-256color|mouse|attached")
    sys.exit(0)

if sub == "list-keys":
    if cmd_args[1:] == ["-T", "root"]:
        if target == "chief":
            print(chief_root_keys())
        else:
            print(workspace_root_keys(drifted=(mode == "workspace_drifted")))
        sys.exit(0)
    if cmd_args[1:] == ["-T", "chief-popup"]:
        if target == "default" and mode != "workspace_drifted":
            for i in range(23):
                print(f"bind-key -T chief-popup M-{i} detach-client")
            sys.exit(0)
        sys.exit(1)
    sys.exit(0)

if sub == "list-sessions":
    if target == "chief":
        print("chief")
    else:
        print("assistant")
        print("system")
    sys.exit(0)

if sub == "new-session":
    if mode == "probe_create_fail":
        sys.exit(1)
    sess = ""
    for idx, tok in enumerate(cmd_args):
        if tok == "-s" and idx + 1 < len(cmd_args):
            sess = cmd_args[idx + 1]
            break
    if sess:
        (state_dir / f"probe_{target}.txt").write_text(sess, encoding="utf-8")
        (state_dir / f"scroll_{target}_{sess}.txt").write_text("0|", encoding="utf-8")
    sys.exit(0)

if sub == "attach-session":
    sess = ""
    for idx, tok in enumerate(cmd_args):
        if tok == "-t" and idx + 1 < len(cmd_args):
            sess = cmd_args[idx + 1].lstrip("=")
            break
    probe_file = state_dir / f"probe_{target}.txt"
    if not probe_file.is_file() or probe_file.read_text(encoding="utf-8").strip() != sess:
        sys.stderr.write(f"can't find session: {sess}\n")
        sys.exit(1)
    fd = sys.stdin.fileno()
    old_attrs = None
    try:
        if os.isatty(fd):
            old_attrs = termios.tcgetattr(fd)
            tty.setraw(fd, termios.TCSANOW)
        buf = b""
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            r, _, _ = select.select([fd], [], [], 0.05)
            if not r:
                continue
            chunk = os.read(fd, 1024)
            if not chunk:
                break
            buf += chunk
            if b"\x1b[<64;" in buf and mode != "workspace_drifted":
                (state_dir / f"scroll_{target}_{sess}.txt").write_text("1|3", encoding="utf-8")
            if b"q" in chunk or b"\x02d" in buf:
                break
    finally:
        if old_attrs is not None:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
            except Exception:
                pass
    sys.exit(0)

if sub == "display-message":
    if "#{T:status-format[0]}" in cmd_args:
        print("clean-tab")
        sys.exit(0)
    if "#{pane_in_mode}|#{scroll_position}" in cmd_args:
        raw_t = ""
        for idx, tok in enumerate(cmd_args):
            if tok == "-t" and idx + 1 < len(cmd_args):
                raw_t = cmd_args[idx + 1]
                break
        sess = raw_t.lstrip("=").split(":", 1)[0]
        sf = state_dir / f"scroll_{target}_{sess}.txt"
        if sf.is_file():
            print(sf.read_text(encoding="utf-8").strip())
        else:
            print("0|")
        sys.exit(0)
    sys.exit(0)

if sub in ("detach-client", "kill-session"):
    if sub == "kill-session":
        sess = ""
        for idx, tok in enumerate(cmd_args):
            if tok == "-t" and idx + 1 < len(cmd_args):
                sess = cmd_args[idx + 1].lstrip("=")
                break
        (state_dir / f"killed_{target}.txt").write_text(sess, encoding="utf-8")
    sys.exit(0)

sys.exit(0)
"##;
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn build_path_with(prefix: &Path) -> String {
        let base = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
        format!("{}:{base}", prefix.display())
    }

    fn assert_all_tmux_calls_cleared_env(calls_path: &Path) {
        let raw = fs::read_to_string(calls_path).expect("fake tmux recorded zero calls");
        let mut count = 0usize;
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            count += 1;
            assert!(
                line.contains("\"tmux\": \"\""),
                "doctor leaked inherited TMUX env into tmux call: {line}"
            );
            assert!(
                line.contains("\"tmux_pane\": \"\""),
                "doctor leaked inherited TMUX_PANE env into tmux call: {line}"
            );
        }
        assert!(count > 0, "expected at least one tmux invocation");
    }

    #[test]
    fn doctor_check_strips_inherited_tmux_env_from_chief_socket() {
        let root = temp_dir("chief-env-strip");
        let _guard = DirGuard(root.clone());
        let home = root.join("home");
        let fake_bin = root.join("bin");
        let state = root.join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&state).unwrap();
        write_fake_tmux(&fake_bin);

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let out = Command::new(hub_bin)
            .args(["--doctor", "--check"])
            .env("HOME", &home)
            .env("PATH", build_path_with(&fake_bin))
            .env("FAKE_TMUX_STATE", &state)
            .env("FAKE_TMUX_MODE", "healthy")
            .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
            .env("TMUX_PANE", "%1")
            .output()
            .expect("run pure-hub --doctor --check");

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_all_tmux_calls_cleared_env(&state.join("calls.jsonl"));
        assert!(
            stdout.contains("[OK]   [Mouse] terminal-features: 7 rules (guard=1)"),
            "expected workspace guard=1, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Mouse] client /dev/pts/2 (-L chief): tmux-256color (mouse)"),
            "expected -L chief client fallback label, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Mouse] mouse bindings: all 6 core bindings ok"),
            "expected all 6 workspace mouse bindings ok, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Keys] root hotkeys: 16 bindings (expected 16)"),
            "expected 16 workspace root hotkeys, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Keys] chief-popup table: 23 bindings active"),
            "expected chief-popup table active on workspace server, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Mouse] PTY wheel probe: copy-mode (1|3)"),
            "expected PTY wheel probe copy-mode (1|3) on workspace server, got:\n{stdout}"
        );
        assert!(
            !stdout.contains("[FAIL] [Mouse]") && !stdout.contains("[FAIL] [Keys]"),
            "unexpected tmux/mouse/keys failure:\n{stdout}"
        );
        let probe_name = fs::read_to_string(state.join("probe_default.txt"))
            .expect("PTY probe session must be created on default workspace server");
        assert!(
            probe_name.trim().starts_with("__doctor_probe_"),
            "probe session must use __doctor_probe_<pid> naming, got {probe_name:?}"
        );
        assert!(
            !state.join("probe_chief.txt").exists(),
            "PTY probe session must NEVER be created on chief server"
        );
        let killed_name = fs::read_to_string(state.join("killed_default.txt"))
            .expect("PTY probe session must be cleaned up on default workspace server");
        assert_eq!(
            killed_name.trim(),
            probe_name.trim(),
            "doctor must clean up the exact probe session it created"
        );
    }

    #[test]
    fn doctor_check_reports_real_workspace_failures_when_workspace_drifted() {
        let root = temp_dir("workspace-drifted");
        let _guard = DirGuard(root.clone());
        let home = root.join("home");
        let fake_bin = root.join("bin");
        let state = root.join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&state).unwrap();
        write_fake_tmux(&fake_bin);

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let out = Command::new(hub_bin)
            .args(["--doctor", "--check"])
            .env("HOME", &home)
            .env("PATH", build_path_with(&fake_bin))
            .env("FAKE_TMUX_STATE", &state)
            .env("FAKE_TMUX_MODE", "workspace_drifted")
            .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
            .env("TMUX_PANE", "%1")
            .output()
            .expect("run pure-hub --doctor --check");

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "drifted workspace must fail doctor");
        assert_all_tmux_calls_cleared_env(&state.join("calls.jsonl"));
        assert!(
            stdout.contains("[FAIL] [Mouse] mouse bindings: missing: MouseDown1Status"),
            "expected missing MouseDown1Status failure, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[FAIL] [Keys] root hotkeys: 10 bindings (expected 16)"),
            "expected 10/16 root hotkeys failure, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[FAIL] [Keys] chief-popup table: missing chief-popup table"),
            "expected missing chief-popup table failure, got:\n{stdout}"
        );
        assert!(
            stdout.contains("[FAIL] [Mouse] PTY wheel probe: failed (0|)"),
            "expected PTY wheel probe failure when workspace ignores wheel, got:\n{stdout}"
        );
    }

    #[test]
    fn doctor_fix_never_sources_workspace_conf_into_inherited_chief_socket() {
        let root = temp_dir("fix-isolation");
        let _guard = DirGuard(root.clone());
        let home = root.join("home");
        let fake_bin = root.join("bin");
        let state = root.join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(home.join(".tmux.conf"), "set -g mouse on\n").unwrap();
        write_fake_tmux(&fake_bin);

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let _ = Command::new(hub_bin)
            .args(["--doctor", "--fix"])
            .env("HOME", &home)
            .env("PATH", build_path_with(&fake_bin))
            .env("FAKE_TMUX_STATE", &state)
            .env("FAKE_TMUX_MODE", "healthy")
            .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
            .env("TMUX_PANE", "%1")
            .output()
            .expect("run pure-hub --doctor --fix");

        assert_all_tmux_calls_cleared_env(&state.join("calls.jsonl"));
        assert!(
            state.join("sourced_default.txt").is_file(),
            "doctor --fix must source ~/.tmux.conf on default workspace server"
        );
        assert!(
            !state.join("sourced_chief.txt").exists(),
            "doctor --fix must NEVER source ~/.tmux.conf into inherited -L chief server"
        );
    }

    #[test]
    fn doctor_check_reports_workspace_offline_even_when_inside_chief_socket() {
        let root = temp_dir("workspace-offline");
        let _guard = DirGuard(root.clone());
        let home = root.join("home");
        let fake_bin = root.join("bin");
        let state = root.join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&state).unwrap();
        write_fake_tmux(&fake_bin);

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let out = Command::new(hub_bin)
            .args(["--doctor", "--check"])
            .env("HOME", &home)
            .env("PATH", build_path_with(&fake_bin))
            .env("FAKE_TMUX_STATE", &state)
            .env("FAKE_TMUX_MODE", "workspace_offline")
            .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
            .env("TMUX_PANE", "%1")
            .output()
            .expect("run pure-hub --doctor --check");

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_all_tmux_calls_cleared_env(&state.join("calls.jsonl"));
        assert!(
            stdout.contains("[WARN] [Mouse] tmux server: offline"),
            "expected workspace offline warn rather than inspecting chief socket, got:\n{stdout}"
        );
        assert!(
            !stdout.contains("[FAIL] [Mouse]") && !stdout.contains("[FAIL] [Keys]"),
            "chief socket must not trigger false workspace failures:\n{stdout}"
        );
    }

    #[test]
    fn doctor_check_fails_closed_when_probe_session_creation_fails() {
        let root = temp_dir("probe-create-fail");
        let _guard = DirGuard(root.clone());
        let home = root.join("home");
        let fake_bin = root.join("bin");
        let state = root.join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&state).unwrap();
        write_fake_tmux(&fake_bin);

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let out = Command::new(hub_bin)
            .args(["--doctor", "--check"])
            .env("HOME", &home)
            .env("PATH", build_path_with(&fake_bin))
            .env("FAKE_TMUX_STATE", &state)
            .env("FAKE_TMUX_MODE", "probe_create_fail")
            .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
            .env("TMUX_PANE", "%1")
            .output()
            .expect("run pure-hub --doctor --check");

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_all_tmux_calls_cleared_env(&state.join("calls.jsonl"));
        assert!(
            stdout.contains("[FAIL] [Mouse] PTY wheel probe: failed to create probe session"),
            "new-session failure must fail closed rather than silently skipping PTY probe:\n{stdout}"
        );
    }

    #[test]
    fn doctor_check_and_fix_real_isolated_tmux_default_vs_chief_servers() {
        let has_tmux = Command::new("tmux")
            .arg("-V")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !has_tmux {
            return;
        }

        let root = temp_dir("real-tmux");
        let _dir_guard = DirGuard(root.clone());
        // Keep tmux socket path short under /tmp so macOS stays well below the 104B AF_UNIX sun_path cap.
        let tmux_tmpdir = short_tmux_tmpdir();
        let home = root.join("home");
        fs::create_dir_all(home.join(".config/debian")).unwrap();
        let _tmux_guard = TmuxTmpdirGuard(tmux_tmpdir.clone());

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let ws_conf_src = fs::read_to_string(repo_root.join("coo/debian/tmux.conf")).unwrap();
        // Omit TPM bootstrap line so test does not require ~/.tmux/plugins/tpm inside temp HOME.
        let ws_conf_clean: String = ws_conf_src
            .lines()
            .filter(|ln| !ln.trim_start().starts_with("run '~/.tmux/plugins/tpm/tpm'"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let ws_conf_path = home.join(".config/debian/tmux.conf");
        fs::write(&ws_conf_path, ws_conf_clean).unwrap();
        fs::write(home.join(".tmux.conf"), format!("source-file {}\n", ws_conf_path.display())).unwrap();

        let chief_conf_src = fs::read_to_string(repo_root.join("coo/debian/chief-tmux.conf")).unwrap();
        let chief_conf_path = home.join(".config/debian/chief-tmux.conf");
        fs::write(&chief_conf_path, chief_conf_src).unwrap();

        let run_iso = |args: &[&str]| {
            Command::new("tmux")
                .env_remove("TMUX")
                .env_remove("TMUX_PANE")
                .env("HOME", &home)
                .env("TMUX_TMPDIR", &tmux_tmpdir)
                .args(args)
                .output()
                .expect("spawn isolated tmux")
        };

        let start_ws = run_iso(&[
            "-f",
            &ws_conf_path.to_string_lossy(),
            "new-session",
            "-d",
            "-s",
            "assistant",
            "sleep 60",
        ]);
        assert!(
            start_ws.status.success(),
            "failed starting isolated workspace tmux: {}",
            String::from_utf8_lossy(&start_ws.stderr)
        );

        let start_chief = run_iso(&[
            "-L",
            "chief",
            "-f",
            &chief_conf_path.to_string_lossy(),
            "new-session",
            "-d",
            "-s",
            "chief",
            "sleep 60",
        ]);
        assert!(
            start_chief.status.success(),
            "failed starting isolated chief tmux: {}",
            String::from_utf8_lossy(&start_chief.stderr)
        );

        let chief_meta = run_iso(&[
            "-L",
            "chief",
            "display-message",
            "-p",
            "#{socket_path},#{pid},0|#{pane_id}",
        ]);
        assert!(chief_meta.status.success());
        let meta_str = String::from_utf8_lossy(&chief_meta.stdout);
        let (chief_tmux_env, chief_pane_env) = meta_str
            .trim()
            .split_once('|')
            .expect("chief socket metadata");

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let doc_out = Command::new(hub_bin)
            .args(["--doctor", "--check"])
            .env("HOME", &home)
            .env("TMUX_TMPDIR", &tmux_tmpdir)
            .env("TMUX", chief_tmux_env)
            .env("TMUX_PANE", chief_pane_env)
            .output()
            .expect("run real pure-hub --doctor --check");
        let stdout = String::from_utf8_lossy(&doc_out.stdout);

        assert!(
            stdout.contains("[OK]   [Mouse] global mouse: mouse=on"),
            "real tmux global mouse failed:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Mouse] terminal-features:") && stdout.contains("(guard=1)"),
            "real tmux terminal-features guard=1 failed:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Mouse] mouse bindings: all 6 core bindings ok"),
            "real tmux mouse bindings failed:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Keys] root hotkeys: 16 bindings (expected 16)"),
            "real tmux root hotkeys failed:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Keys] chief-popup table:") && stdout.contains("bindings active"),
            "real tmux chief-popup table failed:\n{stdout}"
        );
        assert!(
            stdout.contains("[OK]   [Mouse] PTY wheel probe: copy-mode (1|3)"),
            "real tmux PTY wheel probe failed:\n{stdout}"
        );

        // Verify --doctor --fix from inside -L chief does NOT clobber chief-tmux.conf.
        let _ = Command::new(hub_bin)
            .args(["--doctor", "--fix"])
            .env("HOME", &home)
            .env("TMUX_TMPDIR", &tmux_tmpdir)
            .env("TMUX", chief_tmux_env)
            .env("TMUX_PANE", chief_pane_env)
            .output()
            .expect("run real pure-hub --doctor --fix");

        let chief_status = run_iso(&["-L", "chief", "show-options", "-gqv", "status"]);
        assert_eq!(
            String::from_utf8_lossy(&chief_status.stdout).trim(),
            "off",
            "doctor --fix clobbered chief status=off with workspace tmux.conf"
        );
        let chief_sessions = run_iso(&["-L", "chief", "list-sessions", "-F", "#{session_name}"]);
        assert_eq!(
            String::from_utf8_lossy(&chief_sessions.stdout).trim(),
            "chief",
            "chief server should not have leftover probe sessions"
        );
        let chief_popup = run_iso(&["-L", "chief", "list-keys", "-T", "chief-popup"]);
        assert!(
            !chief_popup.status.success(),
            "doctor --fix leaked workspace chief-popup table into chief server"
        );
        let ws_sessions = run_iso(&["list-sessions", "-F", "#{session_name}"]);
        assert_eq!(
            String::from_utf8_lossy(&ws_sessions.stdout).trim(),
            "assistant",
            "workspace server should have cleaned up probe session"
        );
    }

    #[test]
    fn doctor_check_emits_deterministic_check_order_and_native_sync_results() {
        let root = temp_dir("det-order");
        let _guard = DirGuard(root.clone());
        let home = root.join("home");
        let fake_bin = root.join("bin");
        let state = root.join("state");
        let fake_repo = root.join("pure");
        fs::create_dir_all(home.join(".config/debian")).unwrap();
        fs::create_dir_all(home.join(".config/systemd/user")).unwrap();
        fs::create_dir_all(fake_repo.join("coo/debian")).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&state).unwrap();
        write_fake_tmux(&fake_bin);
        // Failing external `diff` stub proves native Rust sync never spawns `diff` (and fails RED
        // against pre-Wave-4A-1 binaries that still shelled out to `diff -rq`).
        let fake_diff = fake_bin.join("diff");
        fs::write(&fake_diff, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&fake_diff, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(fake_repo.join("coo/debian/tmux.conf"), "set -g mouse on\n").unwrap();
        fs::write(home.join(".config/debian/tmux.conf"), "set -g mouse on\n").unwrap();
        fs::write(fake_repo.join("coo/debian/demo.service"), "[Unit]\n").unwrap();
        fs::write(home.join(".config/systemd/user/demo.service"), "[Unit]\n").unwrap();

        let hub_bin = env!("CARGO_BIN_EXE_pure-hub");
        let extract_order = |stdout: &str| -> Vec<String> {
            stdout
                .lines()
                .filter(|ln| ln.starts_with('['))
                .map(|ln| {
                    // Strip leading status tag (`[OK]`/`[WARN]`/`[FAIL]`) and volatile value after `:`
                    // so we compare exact `[Group] label` order independent of CI timing jitter.
                    let after_tag = ln.find(" [").map_or(ln, |idx| &ln[idx + 1..]);
                    after_tag.split(':').next().unwrap_or(after_tag).to_string()
                })
                .collect()
        };

        let mut baseline_order: Option<Vec<String>> = None;
        for run_idx in 0..4 {
            let out = Command::new(hub_bin)
                .args(["--doctor", "--check"])
                .env("HOME", &home)
                .env("PURE_REPO", &fake_repo)
                .env("PATH", build_path_with(&fake_bin))
                .env("FAKE_TMUX_STATE", &state)
                .env("FAKE_TMUX_MODE", "healthy")
                .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
                .env("TMUX_PANE", "%1")
                .output()
                .expect("run pure-hub --doctor --check");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("[OK]   [Sync] ~/pure sync: identical"),
                "run {run_idx}: expected native ~/pure sync identical, got:\n{stdout}"
            );
            let order = extract_order(&stdout);
            assert!(
                order.len() >= 35,
                "run {run_idx}: unexpectedly short check list: {}",
                order.len()
            );
            if let Some(ref base) = baseline_order {
                assert_eq!(
                    &order, base,
                    "run {run_idx}: check order drifted across repeated runs"
                );
            } else {
                baseline_order = Some(order);
            }
        }

        // Introduce a real byte drift and verify native sync detects it cleanly.
        fs::write(home.join(".config/debian/tmux.conf"), "set -g mouse off\n").unwrap();
        let drifted_out = Command::new(hub_bin)
            .args(["--doctor", "--check"])
            .env("HOME", &home)
            .env("PURE_REPO", &fake_repo)
            .env("PATH", build_path_with(&fake_bin))
            .env("FAKE_TMUX_STATE", &state)
            .env("FAKE_TMUX_MODE", "healthy")
            .env("TMUX", "/tmp/tmux-1000/chief,12345,0")
            .env("TMUX_PANE", "%1")
            .output()
            .expect("run pure-hub --doctor --check drifted");
        let drifted_stdout = String::from_utf8_lossy(&drifted_out.stdout);
        assert!(
            drifted_stdout.contains("[WARN] [Sync] ~/pure sync: diff detected: tmux.conf"),
            "expected native ~/pure sync to detect tmux.conf drift, got:\n{drifted_stdout}"
        );
    }
}
