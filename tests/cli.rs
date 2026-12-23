#![cfg(unix)]
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};

#[test]
fn signed_wal_recovery_and_verification() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wardgate"));
        cmd.current_dir(dir.path());
        cmd
    };
    assert!(cli()
        .args(["keygen", "--out-dir", ".", "--origin", "audit.example"])
        .status()
        .unwrap()
        .success());
    fs::write(
        path("policy"),
        "version: 1\ndefaults: {action: allow, redact_secrets_in_responses: true}\ntools: []",
    )
    .unwrap();
    let wrap = || {
        let mut child = cli()
            .args([
                "wrap",
                "--policy",
                "policy",
                "--audit-log",
                "log",
                "--deployment-key",
                "deployment.key",
                "--signing-key",
                "wardgate.key",
                "--checkpoint",
                "cp",
                "--",
                "/bin/cat",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _=child.stdin.take().unwrap().write_all(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"q":"AKIAABCDEFGHIJKLMNOP"}}}
"#);
        child.wait_with_output().unwrap()
    };
    let verify = |extra: &[&str]| {
        cli()
            .args([
                "verify",
                "--log",
                "log",
                "--checkpoint",
                "cp",
                "--pubkey",
                "wardgate.pub",
            ])
            .args(extra)
            .output()
            .unwrap()
            .status
            .code()
            .unwrap()
    };
    let out = wrap();
    assert!(out.status.success(), "{:?}", out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("-32001"));
    let original = fs::read(path("log")).unwrap();
    let entry: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(entry["decision"], "deny");
    let key = fs::read(path("deployment.key"))
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        entry["args_hash"],
        blake3::keyed_hash(&key, br#"{"q":"AKIAABCDEFGHIJKLMNOP"}"#)
            .to_hex()
            .as_str()
    );
    assert_eq!(verify(&[]), 0);
    assert_eq!(verify(&["--root", &"00".repeat(32)]), 2);
    fs::copy(path("cp"), path("previous")).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(path("log"))
        .unwrap()
        .write_all(b"{\"seq\":")
        .unwrap();
    assert_eq!(verify(&[]), 3);
    assert!(wrap().status.success());
    let log = fs::read_to_string(path("log")).unwrap();
    assert_eq!(log.lines().count(), 2);
    assert!(log.as_bytes().starts_with(&original));
    assert_eq!(verify(&["--prev-checkpoint", "previous"]), 0);
    let cp = fs::read_to_string(path("cp")).unwrap();
    fs::write(path("cp"), cp.replace("timestamp_ns: ", "timestamp_ns: 0")).unwrap();
    assert_eq!(verify(&[]), 2);
    fs::write(path("cp"), &cp).unwrap();
    fs::write(path("log"), log.replacen("deny", "allow", 1)).unwrap();
    assert_eq!(verify(&[]), 2);
    assert!(!wrap().status.success());
    fs::write(path("newer"), cp).unwrap();
    fs::copy(path("previous"), path("cp")).unwrap();
    fs::write(path("log"), original).unwrap();
    assert_eq!(verify(&["--prev-checkpoint", "newer"]), 2);
    for file in ["wardgate.key", "deployment.key"] {
        fs::set_permissions(path(file), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!wrap().status.success());
        fs::set_permissions(path(file), fs::Permissions::from_mode(0o600)).unwrap();
    }
}
#[test]
fn child_env_and_response() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy");
    for enabled in [false, true] {
        fs::write(
            &policy,
            format!("version: 1\ndefaults: {{redact_secrets_in_responses: {enabled}}}\ntools: []"),
        )
        .unwrap();
        let out=Command::new(env!("CARGO_BIN_EXE_wardgate")).args(["wrap","--policy"]).arg(&policy).args(["--","/bin/sh","-c",r#"test -z "$SVC_TOKEN$AWS_REGION$GITHUB_USER$OPENAI_PROJECT$ANTHROPIC_USER$DB_PASSWORD$OTHER_KEY$DB_SECRET" && echo "$SAFE""#]).envs(["SVC_TOKEN","AWS_REGION","GITHUB_USER","OPENAI_PROJECT","ANTHROPIC_USER","DB_PASSWORD","OTHER_KEY","DB_SECRET"].map(|k|(k,"filtered"))).env("SAFE","AKIAABCDEFGHIJKLMNOP").output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap().trim(),
            if enabled {
                "[REDACTED:AWS]"
            } else {
                "AKIAABCDEFGHIJKLMNOP"
            }
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn sandbox_paths_and_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let policy = path.join("policy");
    let wrap = |script: &str| {
        Command::new(env!("CARGO_BIN_EXE_wardgate"))
            .args(["wrap", "--require-sandbox", "--policy"])
            .arg(&policy)
            .args(["--", "/bin/sh", "-c", script])
            .current_dir(path)
            .output()
            .unwrap()
    };
    fs::write(
        &policy,
        "version: 1\ntools: []\nsandbox: {read_only_paths: [/wardgate/nonexistent]}",
    )
    .unwrap();
    let failure = wrap("echo ran");
    assert!(!failure.status.success() && failure.stdout.is_empty());
    fs::write(&policy, "version: 1\ntools: []").unwrap();
    if !wrap("true").status.success() {
        // Kernels without ABI 4 must refuse the required sandbox.
        let result = wrap("echo ran");
        assert!(!result.status.success() && result.stdout.is_empty());
        return;
    }
    fs::create_dir(path.join("rw")).unwrap();
    fs::write(path.join("ro"), "hello").unwrap();
    let mut paths = vec![path.join("ro")];
    paths.extend(
        ["/usr", "/lib", "/bin", "/lib64"]
            .map(std::path::PathBuf::from)
            .into_iter()
            .filter(|p| p.exists()),
    );
    fs::write(&policy,serde_json::json!({"version":1,"tools":[],"sandbox":{"read_only_paths":paths,"read_write_paths":[path.join("rw")],"allowed_tcp_ports":[443]}}).to_string()).unwrap();
    let out = wrap("cat ro && echo yes >rw/test && ! cat policy && ! (echo no >ro)");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"hello\n");
    assert_eq!(fs::read(path.join("ro")).unwrap(), b"hello");
    assert_eq!(fs::read(path.join("rw/test")).unwrap(), b"yes\n");
}

#[test]
fn init_refuses_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wardgate"));
        cmd.current_dir(dir.path());
        cmd
    };
    let first = cli()
        .args(["init", "--preset", "filesystem"])
        .output()
        .unwrap();
    assert!(first.status.success(), "{first:?}");
    assert!(dir.path().join("policy.yaml").exists());
    let second = cli().args(["init", "--preset", "github"]).output().unwrap();
    assert!(!second.status.success());
    let forced = cli()
        .args(["init", "--preset", "github", "--force"])
        .output()
        .unwrap();
    assert!(forced.status.success(), "{forced:?}");
    let yaml = fs::read_to_string(dir.path().join("policy.yaml")).unwrap();
    assert!(yaml.contains("get_file_contents"));
}

#[test]
fn proof_cli_round_trip_and_rejects_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wardgate"));
        cmd.current_dir(dir.path());
        cmd
    };
    assert!(cli()
        .args(["keygen", "--out-dir", "."])
        .status()
        .unwrap()
        .success());
    fs::write(
        path("policy"),
        "version: 1\ndefaults: {action: allow}\ntools: []",
    )
    .unwrap();
    let mut child = cli()
        .args([
            "wrap",
            "--policy",
            "policy",
            "--audit-log",
            "log",
            "--",
            "/bin/cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}
"#,
        )
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    let proof = cli()
        .args(["proof", "--log", "log", "--index", "0", "--out", "inc.json"])
        .output()
        .unwrap();
    assert!(proof.status.success(), "{proof:?}");
    assert!(cli()
        .args(["verify-proof", "--proof", "inc.json"])
        .status()
        .unwrap()
        .success());
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(path("inc.json")).unwrap()).unwrap();
    value["path"].as_array_mut().unwrap().pop();
    fs::write(path("inc.json"), serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(!cli()
        .args(["verify-proof", "--proof", "inc.json"])
        .status()
        .unwrap()
        .success());
}

#[test]
fn policy_test_explain_and_diff() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("policy.yaml"),
        "version: 1\ntools: [{name: echo, action: allow}, {name: shell_exec, action: deny}]",
    )
    .unwrap();
    fs::write(
        dir.path().join("cases.json"),
        r#"[{"name":"allow-echo","tool":"echo","arguments":{},"expect":"allow"},{"name":"deny-shell","tool":"shell_exec","arguments":{},"expect":"deny"}]"#,
    )
    .unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_wardgate"));
        cmd.current_dir(dir.path());
        cmd
    };
    let test = cli()
        .args([
            "policy",
            "test",
            "--policy",
            "policy.yaml",
            "--cases",
            "cases.json",
        ])
        .output()
        .unwrap();
    assert!(test.status.success(), "{test:?}");
    let explain = cli()
        .args([
            "policy",
            "explain",
            "--policy",
            "policy.yaml",
            "--tool",
            "shell_exec",
            "--args",
            "{}",
        ])
        .output()
        .unwrap();
    assert!(explain.status.success(), "{explain:?}");
    assert!(String::from_utf8_lossy(&explain.stdout).contains("shell_exec"));
    fs::write(
        dir.path().join("next.yaml"),
        "version: 1\ntools: [{name: echo, action: allow}, {name: shell_exec, action: allow}]",
    )
    .unwrap();
    let diff = cli()
        .args([
            "policy",
            "diff",
            "--old",
            "policy.yaml",
            "--new",
            "next.yaml",
        ])
        .output()
        .unwrap();
    assert!(diff.status.success(), "{diff:?}");
    assert!(String::from_utf8_lossy(&diff.stdout).contains("Widened"));
}
