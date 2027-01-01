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
            format!("version: 1\ndefaults: {{redact_secrets_in_responses: {enabled}}}\nsandbox: {{env_passthrough: [SAFE]}}\ntools: []"),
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

#[test]
fn verify_requires_anchor_and_detects_unanchored_tampering() {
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
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}
"#,
        )
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    let original = fs::read_to_string(path("log")).unwrap();
    assert!(original.contains("\"decision\":\"allow\""));
    fs::write(path("tampered"), original.replacen("allow", "deny", 1)).unwrap();

    let unanchored = cli()
        .args(["verify", "--log", "tampered"])
        .output()
        .unwrap();
    assert_ne!(unanchored.status.code(), Some(0), "{unanchored:?}");
    let err = String::from_utf8_lossy(&unanchored.stderr);
    assert!(
        err.contains("unanchored") && err.contains("--checkpoint"),
        "{err}"
    );

    let anchored = cli()
        .args([
            "verify",
            "--log",
            "tampered",
            "--checkpoint",
            "cp",
            "--pubkey",
            "wardgate.pub",
        ])
        .output()
        .unwrap();
    assert_eq!(anchored.status.code(), Some(2), "{anchored:?}");

    let structural = cli()
        .args(["verify", "--log", "tampered", "--allow-unanchored"])
        .output()
        .unwrap();
    assert_eq!(structural.status.code(), Some(0), "{structural:?}");
}

#[test]
fn relative_policy_and_runtime_paths_are_rejected_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    fs::write(
        &policy,
        "version: 1\ntools: []\nsandbox: {read_only_paths: [repo/data]}",
    )
    .unwrap();
    let sandbox = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["validate-policy", "--policy"])
        .arg(&policy)
        .output()
        .unwrap();
    assert!(!sandbox.status.success(), "{sandbox:?}");
    let sandbox_err = format!(
        "{}{}",
        String::from_utf8_lossy(&sandbox.stdout),
        String::from_utf8_lossy(&sandbox.stderr)
    );
    assert!(
        sandbox_err.contains("must be an absolute path") && sandbox_err.contains("repo/data"),
        "{sandbox_err}"
    );

    fs::write(
        &policy,
        "version: 1\ntools: [{name: fs_read, action: allow, path_allow: ['repo/README.md']}]",
    )
    .unwrap();
    let allow = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["validate-policy", "--policy"])
        .arg(&policy)
        .output()
        .unwrap();
    assert!(!allow.status.success(), "{allow:?}");
    let allow_err = format!(
        "{}{}",
        String::from_utf8_lossy(&allow.stdout),
        String::from_utf8_lossy(&allow.stderr)
    );
    assert!(
        allow_err.contains("must be an absolute path") && allow_err.contains("repo/README.md"),
        "{allow_err}"
    );

    fs::write(
        &policy,
        "version: 1\ntools: [{name: fs_read, action: allow, path_allow: ['/data/**']}]",
    )
    .unwrap();
    let explain = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "policy",
            "explain",
            "--policy",
            policy.to_str().unwrap(),
            "--tool",
            "fs_read",
            "--args",
            r#"{"path":"repo/README.md"}"#,
        ])
        .output()
        .unwrap();
    assert!(explain.status.success(), "{explain:?}");
    let explained = String::from_utf8_lossy(&explain.stdout);
    assert!(
        explained.contains("must be an absolute path") && explained.contains("repo/README.md"),
        "{explained}"
    );

    let traversal = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "policy",
            "explain",
            "--policy",
            policy.to_str().unwrap(),
            "--tool",
            "fs_read",
            "--args",
            r#"{"path":"/data/../etc/passwd"}"#,
        ])
        .output()
        .unwrap();
    assert!(traversal.status.success(), "{traversal:?}");
    let traversed = String::from_utf8_lossy(&traversal.stdout);
    assert!(
        traversed.contains("lexical confinement") || traversed.contains(".."),
        "{traversed}"
    );
}

#[test]
fn preflight_preserves_block_findings_and_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let skill = dir.path().join("skill");
    fs::create_dir(&skill).unwrap();
    let bin = dir.path().join("skill-gate");
    fs::write(
        &bin,
        "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"BLOCK\",\"bundle_sha256\":\"00\",\"summary\":\"blocked\",\"findings\":[{\"rule\":\"dangerous-hook\",\"severity\":\"high\"}]}'\nexit 20\n",
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let blocked = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "preflight",
            "--path",
            skill.to_str().unwrap(),
            "--skill-gate-bin",
            bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(20), "{blocked:?}");
    let stdout = String::from_utf8_lossy(&blocked.stdout);
    assert!(stdout.contains("\"findings\""), "{stdout}");
    assert!(stdout.contains("dangerous-hook"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"BLOCK\""), "{stdout}");

    fs::write(
        &bin,
        "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"WARN\",\"bundle_sha256\":\"00\",\"findings\":[{\"rule\":\"warn-hook\"}]}'\nexit 10\n",
    )
    .unwrap();
    let warned = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "preflight",
            "--path",
            skill.to_str().unwrap(),
            "--skill-gate-bin",
            bin.to_str().unwrap(),
            "--fail-on",
            "warn",
        ])
        .output()
        .unwrap();
    assert_eq!(warned.status.code(), Some(10), "{warned:?}");
    assert!(String::from_utf8_lossy(&warned.stdout).contains("warn-hook"));

    fs::write(
        dir.path().join("policy"),
        "version: 1\ndefaults: {action: allow}\ntools: []",
    )
    .unwrap();
    fs::write(
        &bin,
        "#!/bin/sh\nprintf '%s\\n' '{\"schema\":\"skill-gate/v1\",\"verdict\":\"BLOCK\",\"bundle_sha256\":\"00\",\"findings\":[{\"rule\":\"dangerous-hook\"}]}'\nexit 20\n",
    )
    .unwrap();
    let wrap = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "wrap",
            "--policy",
            dir.path().join("policy").to_str().unwrap(),
            "--preflight",
            skill.to_str().unwrap(),
            "--skill-gate-bin",
            bin.to_str().unwrap(),
            "--",
            "/bin/echo",
            "should-not-run",
        ])
        .output()
        .unwrap();
    assert_eq!(wrap.status.code(), Some(20), "{wrap:?}");
    assert!(
        !String::from_utf8_lossy(&wrap.stdout).contains("should-not-run"),
        "{wrap:?}"
    );
    let wrap_err = String::from_utf8_lossy(&wrap.stderr);
    assert!(wrap_err.contains("dangerous-hook"), "{wrap_err}");
}

#[test]
#[cfg(target_os = "linux")]
fn sandbox_is_default_on_and_logs_status() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy");
    fs::write(&policy, "version: 1\ntools: []").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["wrap", "--policy"])
        .arg(&policy)
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sandbox active")
            || stderr.contains("sandbox degraded")
            || stderr.contains("sandbox unavailable"),
        "{stderr}"
    );
}

#[test]
fn verify_receipt_cli_round_trip_and_tamper() {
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
        path("policy.yaml"),
        "version: 1\ntools: [{name: echo, action: allow}]",
    )
    .unwrap();
    let mut child = cli()
        .args([
            "wrap",
            "--policy",
            "policy.yaml",
            "--audit-log",
            "log",
            "--signing-key",
            "wardgate.key",
            "--checkpoint",
            "cp",
            "--receipt-dir",
            "receipts",
            "--",
            "/bin/cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}
"#,
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let receipt = fs::read_dir(path("receipts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let verify = cli()
        .args([
            "verify-receipt",
            "--receipt",
            receipt.to_str().unwrap(),
            "--policy",
            "policy.yaml",
            "--pubkey",
            "wardgate.pub",
            "--checkpoint",
            "cp",
        ])
        .output()
        .unwrap();
    assert!(verify.status.success(), "{verify:?}");
    let mut value: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    value["inclusion_proof"]
        .as_array_mut()
        .unwrap()
        .push(Value::String("00".repeat(32)));
    fs::write(path("tampered.json"), serde_json::to_vec(&value).unwrap()).unwrap();
    let bad = cli()
        .args([
            "verify-receipt",
            "--receipt",
            "tampered.json",
            "--policy",
            "policy.yaml",
            "--pubkey",
            "wardgate.pub",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
#[cfg(target_os = "linux")]
fn wrap_isolates_network_namespace_without_grants() {
    if !wardgate::sandbox::netns_available() {
        eprintln!("skipping netns integration: unprivileged CLONE_NEWNET unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let host = fs::read_link("/proc/self/ns/net").unwrap();
    let policy = dir.path().join("policy");
    fs::write(&policy, "version: 1\ntools: []").unwrap();
    let isolated = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["wrap", "--policy"])
        .arg(&policy)
        .args(["--", "/bin/sh", "-c", "readlink /proc/self/ns/net"])
        .output()
        .unwrap();
    assert!(isolated.status.success(), "{isolated:?}");
    let child_ns = String::from_utf8_lossy(&isolated.stdout).trim().to_owned();
    assert_ne!(child_ns, host.to_string_lossy());
    fs::write(
        &policy,
        "version: 1\nsandbox: {isolate_network: false}\ntools: []",
    )
    .unwrap();
    let granted = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["wrap", "--policy"])
        .arg(&policy)
        .args(["--", "/bin/sh", "-c", "readlink /proc/self/ns/net"])
        .output()
        .unwrap();
    assert!(granted.status.success(), "{granted:?}");
    assert_eq!(
        String::from_utf8_lossy(&granted.stdout).trim(),
        host.to_string_lossy()
    );
}

#[test]
fn witness_server_refuses_non_loopback_listen() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "witness-server",
            "--listen",
            "0.0.0.0:0",
            "--pubkey",
            dir.path().join("missing.pub").to_str().unwrap(),
            "--signing-key",
            dir.path().join("missing.key").to_str().unwrap(),
            "--state",
            dir.path().join("state").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("non-loopback") || stderr.contains("witness-server requires"),
        "{stderr}"
    );
}

#[test]
fn wrap_strips_world_writable_path_from_child() {
    let dir = tempfile::tempdir().unwrap();
    let writable = dir.path().join("ww");
    fs::create_dir(&writable).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
    }
    let policy = dir.path().join("policy");
    fs::write(&policy, "version: 1\ntools: []").unwrap();
    let path = format!(
        "{}:{}",
        writable.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into())
    );
    let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["wrap", "--policy"])
        .arg(&policy)
        .args(["--", "/bin/sh", "-c", "printf %s \"$PATH\""])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let child_path = String::from_utf8_lossy(&out.stdout);
    assert!(
        !child_path
            .split(':')
            .any(|entry| entry == writable.to_str().unwrap()),
        "{child_path}"
    );
}

#[test]
fn degraded_sandbox_opt_in_prints_loud_warning() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy");
    fs::write(&policy, "version: 1\ntools: []").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["wrap", "--allow-degraded-sandbox", "--policy"])
        .arg(&policy)
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("WARNING: sandbox degraded"), "{stderr}");
}

#[test]
fn http_rejects_max_sessions_below_four() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy");
    fs::write(&policy, "version: 1\ntools: []").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args([
            "run",
            "--policy",
            policy.to_str().unwrap(),
            "--upstream",
            "http://127.0.0.1:9/mcp",
            "--listen",
            "127.0.0.1:0",
            "--max-sessions",
            "3",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--max-sessions must be at least 4"),
        "{stderr}"
    );
}

#[test]
fn skill_lock_cli_refuses_missing_manifest() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("policy"),
        "version: 1\ndefaults: {require_skill_lock: true}\ntools: []",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
        .args(["wrap", "--policy", "policy", "--", "/bin/true"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
}
