use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs, process::Command};
use tempfile::TempDir;
use wardgate::audit::{
    checkpoint::Publisher,
    merkle::{leaf, node, Tree},
    AuditLog, Event,
};

struct Fixture(TempDir);
impl Fixture {
    fn new() -> Self {
        let f = Self(tempfile::tempdir().unwrap());
        let dir = f.0.path();
        assert!(Command::new(env!("CARGO_BIN_EXE_wardgate"))
            .arg("keygen")
            .arg("--out-dir")
            .arg(dir)
            .output()
            .unwrap()
            .status
            .success());
        let publisher =
            Publisher::new(&dir.join("wardgate.key"), Some(dir.join("cp")), None).unwrap();
        let log = AuditLog::open(&dir.join("log"), None, Some(publisher), true).unwrap();
        for tool in ["first", "middle", "last"] {
            log.record(Event {
                session: "test",
                direction: "request",
                tool,
                args: &serde_json::json!({}),
                decision: "allow",
                rule: "test",
                redacted: 0,
                latency_us: 1,
                client_id: "",
            })
            .unwrap();
            if tool == "first" {
                for name in ["log", "cp"] {
                    fs::copy(dir.join(name), dir.join(format!("old-{name}"))).unwrap();
                }
            }
        }
        drop(log);
        f.verify(&[], 0);
        f
    }
    fn verify(&self, flags: &[&str], code: i32) {
        let out = Command::new(env!("CARGO_BIN_EXE_wardgate"))
            .current_dir(self.0.path())
            .args([
                "verify",
                "--log",
                "log",
                "--checkpoint",
                "cp",
                "--pubkey",
                "wardgate.pub",
            ])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
    }
    fn edit(&self, file: &str, change: impl FnOnce(String) -> String) {
        let path = self.0.path().join(file);
        fs::write(&path, change(fs::read_to_string(&path).unwrap())).unwrap();
    }
}
#[test]
fn one_byte_mid_log_edit() {
    let f = Fixture::new();
    f.edit("log", |s| s.replacen("middle", "middLe", 1));
    f.verify(&[], 2);
}
#[test]
fn deleted_middle_line() {
    let f = Fixture::new();
    f.edit("log", |s| {
        s.split_inclusive('\n')
            .filter(|l| !l.contains("middle"))
            .collect()
    });
    f.verify(&[], 2);
}
#[test]
fn signed_tree_size_rollback() {
    let f = Fixture::new();
    let dir = f.0.path();
    fs::rename(dir.join("cp"), dir.join("newer")).unwrap();
    for file in ["cp", "log"] {
        fs::copy(dir.join(format!("old-{file}")), dir.join(file)).unwrap();
    }
    f.verify(&[], 0);
    f.verify(&["--prev-checkpoint", "newer"], 2);
}
#[test]
fn forged_ed25519_signature() {
    let f = Fixture::new();
    f.edit("cp", |s| {
        let (head, sig) = s.trim_end().rsplit_once(' ').unwrap();
        let mut raw = STANDARD.decode(sig).unwrap();
        assert_eq!(raw.len(), 68);
        raw[4] ^= 1;
        format!("{head} {}\n", STANDARD.encode(raw))
    });
    f.verify(&[], 2);
}
#[test]
fn truncated_tail_vs_corrupt_prefix() {
    let f = Fixture::new();
    f.edit("log", |s| s + "{\"seq\":");
    f.verify(&[], 3);
    f.edit("log", |s| s.replace("middle", "middLe"));
    f.verify(&[], 2);
}
#[test]
fn cve_2012_2459_no_odd_leaf_duplication() {
    let mut tree = Tree::default();
    for item in [b"a", b"b", b"c"] {
        tree.push(item);
    }
    let root = tree.root();
    assert_eq!(root, node(node(leaf(b"a"), leaf(b"b")), leaf(b"c")));
    tree.push(b"c");
    assert_ne!(root, tree.root());
}

#[test]
fn inclusion_and_consistency_proofs_reject_forgeries() {
    use wardgate::audit::proof::{
        consistency_path, inclusion_path, root_of, verify_consistency, verify_inclusion,
    };
    let f = Fixture::new();
    let (tree, leaves) = wardgate::audit::log::load_leaves(&f.0.path().join("log")).unwrap();
    let proof = inclusion_path(&leaves, 1).unwrap();
    verify_inclusion(leaves[1], 1, tree.size, &proof, tree.root()).unwrap();
    let mut forged = proof.clone();
    forged[0][0] ^= 1;
    assert!(verify_inclusion(leaves[1], 1, tree.size, &forged, tree.root()).is_err());
    assert!(verify_inclusion(
        leaves[1],
        1,
        tree.size,
        &proof[..proof.len() - 1],
        tree.root()
    )
    .is_err());
    let cons = consistency_path(&leaves, 1).unwrap();
    verify_consistency(1, tree.size, root_of(&leaves[..1]), tree.root(), &cons).unwrap();
    assert!(verify_consistency(tree.size, 1, tree.root(), root_of(&leaves[..1]), &cons).is_err());
}
