use pure_cli::setup::{SetupOptions, run_setup};
use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_root(label: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = env::temp_dir().join(format!(
        "pure-setup-atomic-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed_repo(repo: &Path, tmux_content: &str) {
    let deb = repo.join("coo/debian");
    fs::create_dir_all(&deb).unwrap();
    fs::write(deb.join("tmux.conf"), tmux_content).unwrap();
    fs::write(deb.join("bashrc"), "# bashrc\n").unwrap();
    fs::write(
        repo.join("coo/.tmux.conf"),
        "source-file ~/.config/debian/tmux.conf\n",
    )
    .unwrap();
}

fn seed_core_bins(home: &Path) {
    let lb = home.join(".local/bin");
    fs::create_dir_all(&lb).unwrap();
    for b in ["pure", "pure-discord", "pure-hub", "pure-slim"] {
        let p = lb.join(b);
        fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn setup_refuses_symlink_destination_without_clobbering_target() {
    let root = temp_root("symlink");
    let repo = root.join("repo");
    let home = root.join("home");
    seed_repo(&repo, "# overwrite-attempt\n");
    seed_core_bins(&home);

    let sentinel = root.join("sentinel.conf");
    fs::write(&sentinel, "# keep-me\n").unwrap();
    let deb = home.join(".config/debian");
    fs::create_dir_all(&deb).unwrap();
    std::os::unix::fs::symlink(&sentinel, deb.join("tmux.conf")).unwrap();

    let opts = SetupOptions {
        check: false,
        dry_run: false,
        repo_dir: repo,
        home_dir: home.clone(),
        path_env: Some("/nonexistent/bin".to_string()),
    };
    let res = run_setup(&opts);
    assert!(res.is_err(), "setup must refuse symlink destination");
    assert_eq!(
        fs::read_to_string(&sentinel).unwrap(),
        "# keep-me\n",
        "symlink target must not be clobbered"
    );
    assert!(
        fs::symlink_metadata(deb.join("tmux.conf"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn setup_preserves_distinct_backups_within_same_second_and_leaves_no_tmp() {
    let root = temp_root("backups");
    let repo = root.join("repo");
    let home = root.join("home");
    seed_core_bins(&home);

    let deb = home.join(".config/debian");
    fs::create_dir_all(&deb).unwrap();
    fs::write(deb.join("tmux.conf"), "# v1\n").unwrap();

    let opts = SetupOptions {
        check: false,
        dry_run: false,
        repo_dir: repo.clone(),
        home_dir: home.clone(),
        path_env: Some("/nonexistent/bin".to_string()),
    };

    seed_repo(&repo, "# v2\n");
    run_setup(&opts).unwrap();
    seed_repo(&repo, "# v3\n");
    run_setup(&opts).unwrap();

    assert_eq!(fs::read_to_string(deb.join("tmux.conf")).unwrap(), "# v3\n");
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(deb.join("tmux.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    let bak_dir = deb.join(".backups");
    let mut bak_contents: Vec<String> = fs::read_dir(&bak_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("tmux.conf.bak."))
        .map(|e| fs::read_to_string(e.path()).unwrap())
        .collect();
    bak_contents.sort();
    assert_eq!(bak_contents, vec!["# v1\n", "# v2\n"]);

    let leftovers: Vec<String> = fs::read_dir(&deb)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".tmp") || n.contains(".stage"))
        .collect();
    assert!(leftovers.is_empty(), "leftover staging files: {leftovers:?}");
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn setup_refuses_bashrc_symlink_without_clobbering_target() {
    let root = temp_root("bashrc-sym");
    let repo = root.join("repo");
    let home = root.join("home");
    seed_repo(&repo, "# tmux\n");
    seed_core_bins(&home);

    let sentinel = root.join("bashrc.sentinel");
    fs::write(&sentinel, "# keep bashrc\n").unwrap();
    std::os::unix::fs::symlink(&sentinel, home.join(".bashrc")).unwrap();

    let opts = SetupOptions {
        check: false,
        dry_run: false,
        repo_dir: repo,
        home_dir: home.clone(),
        path_env: Some("/nonexistent/bin".to_string()),
    };
    let res = run_setup(&opts);
    assert!(res.is_err(), "setup must refuse symlink ~/.bashrc");
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "# keep bashrc\n");
    assert!(
        fs::symlink_metadata(home.join(".bashrc"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn setup_refuses_invalid_utf8_bashrc_without_wiping() {
    let root = temp_root("bashrc-utf8");
    let repo = root.join("repo");
    let home = root.join("home");
    seed_repo(&repo, "# tmux\n");
    seed_core_bins(&home);

    let bad_bytes = vec![0xff, 0xfe, 0x00, b'h', b'i'];
    fs::write(home.join(".bashrc"), &bad_bytes).unwrap();

    let opts = SetupOptions {
        check: false,
        dry_run: false,
        repo_dir: repo,
        home_dir: home.clone(),
        path_env: Some("/nonexistent/bin".to_string()),
    };
    let res = run_setup(&opts);
    assert!(res.is_err(), "setup must fail on unreadable/invalid UTF-8 ~/.bashrc");
    assert_eq!(fs::read(home.join(".bashrc")).unwrap(), bad_bytes);
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn setup_refuses_dangling_symlink_destination() {
    let root = temp_root("dangling");
    let repo = root.join("repo");
    let home = root.join("home");
    seed_repo(&repo, "# tmux\n");
    seed_core_bins(&home);

    let missing = root.join("missing.conf");
    let deb = home.join(".config/debian");
    fs::create_dir_all(&deb).unwrap();
    std::os::unix::fs::symlink(&missing, deb.join("tmux.conf")).unwrap();

    let opts = SetupOptions {
        check: false,
        dry_run: false,
        repo_dir: repo,
        home_dir: home.clone(),
        path_env: Some("/nonexistent/bin".to_string()),
    };
    let res = run_setup(&opts);
    assert!(res.is_err(), "setup must refuse dangling symlink destination");
    assert!(
        fs::symlink_metadata(deb.join("tmux.conf"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!missing.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn setup_propagates_non_not_found_metadata_error() {
    let root = temp_root("enotdir");
    let repo = root.join("repo");
    let home = root.join("home");
    seed_repo(&repo, "# tmux\n");
    seed_core_bins(&home);

    // Place a regular file where ~/.config/debian directory is expected so metadata returns ENOTDIR.
    let cfg_dir = home.join(".config");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(cfg_dir.join("debian"), "not-a-dir\n").unwrap();

    let opts = SetupOptions {
        check: false,
        dry_run: false,
        repo_dir: repo,
        home_dir: home,
        path_env: Some("/nonexistent/bin".to_string()),
    };
    let res = run_setup(&opts);
    assert!(res.is_err(), "setup must propagate non-NotFound symlink_metadata errors");
    let _ = fs::remove_dir_all(&root);
}
