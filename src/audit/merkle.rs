pub type Hash = [u8; 32];
pub fn leaf(bytes: &[u8]) -> Hash {
    blake3::derive_key("wardgate v1 audit leaf", bytes)
}
pub fn node(left: Hash, right: Hash) -> Hash {
    let mut pair = [0; 64];
    pair[..32].copy_from_slice(&left);
    pair[32..].copy_from_slice(&right);
    blake3::derive_key("wardgate v1 audit node", &pair)
}
/// Each occupied level holds a complete subtree of size 2^level.
/// Folding from smallest to largest splits at the largest power of two < n.
#[derive(Default)]
pub struct Tree {
    levels: Vec<Option<Hash>>,
    pub size: u64,
}
impl Tree {
    pub fn push(&mut self, bytes: &[u8]) {
        let mut hash = leaf(bytes);
        self.size += 1;
        for slot in &mut self.levels {
            match slot.take() {
                Some(left) => hash = node(left, hash),
                None => {
                    *slot = Some(hash);
                    return;
                }
            }
        }
        self.levels.push(Some(hash));
    }
    pub fn root(&self) -> Hash {
        self.levels
            .iter()
            .flatten()
            .copied()
            .reduce(|right, left| node(left, right))
            .unwrap_or_else(|| blake3::derive_key("wardgate v1 audit empty", &[]))
    }
}
#[test]
fn odd_leaf_is_not_duplicated() {
    let mut t = Tree::default();
    for x in [b"a", b"b", b"c"] {
        t.push(x);
    }
    let three = t.root();
    assert_eq!(three, node(node(leaf(b"a"), leaf(b"b")), leaf(b"c")));
    t.push(b"c");
    assert_ne!(three, t.root());
}
