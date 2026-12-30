use pure_supervisor::{build_run_as_user_env_args, run_cmd_timeout};

#[test]
fn build_run_as_user_env_args_places_double_dash_before_env_assignments_and_executes_env() {
    let args = build_run_as_user_env_args("alice", "/tmp/alice", 1000, &["/bin/echo", "ok"])
        .expect("valid cmd should succeed");
    let dd_pos = args.iter().position(|a| a == "--").expect("missing '--'");
    let home_pos = args
        .iter()
        .position(|a| a.starts_with("HOME="))
        .expect("missing HOME=");
    let cmd_pos = args
        .iter()
        .position(|a| a == "/bin/echo")
        .expect("missing /bin/echo");
    assert!(
        dd_pos < home_pos && home_pos < cmd_pos,
        "'--' must appear before HOME= and cmd, got {args:?}"
    );

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (rc, out, err) = run_cmd_timeout("env", &arg_refs, 5.0);
    assert_eq!(rc, 0, "env failed rc={rc} stderr={err:?} args={args:?}");
    assert_eq!(out, "ok\n");
}

#[test]
fn build_run_as_user_env_args_rejects_unsafe_cmd0() {
    for bad in [vec![], vec!["-x"], vec!["--version"], vec!["FOO=bar"]] {
        let res = build_run_as_user_env_args("alice", "/tmp/alice", 1000, &bad);
        assert!(res.is_err(), "expected rejection for cmd={bad:?}, got {res:?}");
    }
}
