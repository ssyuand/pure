use pure_guards::{GuardTarget, check_blocked_opt, rewrite_scp_args, rewrite_ssh_args};

fn target() -> GuardTarget {
    GuardTarget {
        alias: "devbox".to_string(),
        ip: "198.51.100.10".to_string(),
        user: "ops".to_string(),
    }
}

#[test]
fn check_blocked_opt_normalizes_whitespace_around_equals() {
    assert!(check_blocked_opt("ControlMaster = no"));
    assert!(check_blocked_opt("ControlMaster= no"));
    assert!(check_blocked_opt("ControlMaster =no"));
    assert!(check_blocked_opt("ControlPath = none"));
    assert!(check_blocked_opt("ControlPath= none"));
    assert!(check_blocked_opt("ControlPath =none"));
    assert!(!check_blocked_opt("ControlMaster = auto"));
    assert!(!check_blocked_opt("ControlPath = /tmp/cm-%C"));
}

#[test]
fn rewrite_ssh_args_blocks_dash_s_none_shorthand() {
    let tgt = target();
    assert!(rewrite_ssh_args(&tgt, &["-S".into(), "none".into(), "devbox".into()]).is_err());
    assert!(rewrite_ssh_args(&tgt, &["-Snone".into(), "devbox".into()]).is_err());
    assert!(rewrite_ssh_args(&tgt, &["-S".into(), "NONE".into(), "devbox".into()]).is_err());
    assert!(rewrite_ssh_args(&tgt, &["-S".into(), "/tmp/cm.sock".into(), "devbox".into()]).is_ok());

    // In scp, -S specifies the ssh program path (not ControlPath), while -o ControlPath = none is still blocked.
    assert!(rewrite_scp_args(&tgt, &["-S".into(), "none".into(), "devbox:f".into(), ".".into()]).is_ok());
    assert!(rewrite_scp_args(&tgt, &["-o".into(), "ControlPath = none".into(), "devbox:f".into(), ".".into()]).is_err());
}

#[test]
fn rewrite_ssh_and_scp_block_short_flag_clusters() {
    let tgt = target();
    // ssh short-flag clusters (both attached and separate option arguments)
    assert!(rewrite_ssh_args(&tgt, &["-qSnone".into(), "-o".into(), "ControlPath=/tmp/x".into(), "devbox".into()]).is_err());
    assert!(rewrite_ssh_args(&tgt, &["-qS".into(), "none".into(), "-o".into(), "ControlPath=/tmp/x".into(), "devbox".into()]).is_err());
    assert!(rewrite_ssh_args(&tgt, &["-qoControlMaster=no".into(), "-o".into(), "ControlMaster=auto".into(), "devbox".into()]).is_err());
    assert!(rewrite_ssh_args(&tgt, &["-qo".into(), "ControlMaster=no".into(), "-o".into(), "ControlMaster=auto".into(), "devbox".into()]).is_err());
    // Benign ssh clusters remain allowed and normalize host
    let ok_ssh = rewrite_ssh_args(&tgt, &["-qS".into(), "/tmp/cm.sock".into(), "198.51.100.10".into()]).unwrap();
    assert_eq!(ok_ssh.last().map(String::as_str), Some("devbox"));
    // scp short-flag clusters
    assert!(rewrite_scp_args(&tgt, &["-qoControlPath=none".into(), "devbox:f".into(), ".".into()]).is_err());
    assert!(rewrite_scp_args(&tgt, &["-roControlMaster=no".into(), "devbox:f".into(), ".".into()]).is_err());
    // In scp, clustered -qS none still means ssh program path, not ControlPath=none
    assert!(rewrite_scp_args(&tgt, &["-qS".into(), "none".into(), "devbox:f".into(), ".".into()]).is_ok());
}
