use super::merkle::{node, Hash};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InclusionProof {
    pub schema_version: u8,
    pub hash_alg: String,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub leaf_hash: String,
    pub root: String,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub schema_version: u8,
    pub hash_alg: String,
    pub old_size: u64,
    pub new_size: u64,
    pub old_root: String,
    pub new_root: String,
    pub path: Vec<String>,
}

fn largest_pow2_lt(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

pub fn root_of(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => blake3::derive_key("wardgate v1 audit empty", &[]),
        1 => leaves[0],
        n => {
            let k = largest_pow2_lt(n as u64) as usize;
            node(root_of(&leaves[..k]), root_of(&leaves[k..]))
        }
    }
}

pub fn inclusion_path(leaves: &[Hash], index: usize) -> Result<Vec<Hash>> {
    ensure!(index < leaves.len(), "leaf index out of range");
    Ok(path(leaves, index))
}

fn path(leaves: &[Hash], index: usize) -> Vec<Hash> {
    if leaves.len() <= 1 {
        return vec![];
    }
    let k = largest_pow2_lt(leaves.len() as u64) as usize;
    if index < k {
        let mut p = path(&leaves[..k], index);
        p.push(root_of(&leaves[k..]));
        p
    } else {
        let mut p = path(&leaves[k..], index - k);
        p.push(root_of(&leaves[..k]));
        p
    }
}

pub fn verify_inclusion(
    leaf: Hash,
    index: u64,
    size: u64,
    proof: &[Hash],
    root: Hash,
) -> Result<()> {
    ensure!(size > 0 && index < size, "invalid inclusion index");
    let computed = recompute_inclusion(leaf, index, size, proof)?;
    ensure!(computed == root, "inclusion root mismatch");
    Ok(())
}

fn recompute_inclusion(leaf: Hash, index: u64, size: u64, proof: &[Hash]) -> Result<Hash> {
    if size == 1 {
        ensure!(
            proof.is_empty() && index == 0,
            "truncated or extra inclusion path"
        );
        return Ok(leaf);
    }
    ensure!(!proof.is_empty(), "truncated inclusion proof");
    let k = largest_pow2_lt(size);
    let (sibling, rest) = proof.split_last().unwrap();
    if index < k {
        let left = recompute_inclusion(leaf, index, k, rest)?;
        Ok(node(left, *sibling))
    } else {
        let right = recompute_inclusion(leaf, index - k, size - k, rest)?;
        Ok(node(*sibling, right))
    }
}

pub fn consistency_path(leaves: &[Hash], old_size: u64) -> Result<Vec<Hash>> {
    ensure!(
        old_size > 0 && old_size <= leaves.len() as u64,
        "invalid consistency size"
    );
    if old_size == leaves.len() as u64 {
        return Ok(vec![]);
    }
    Ok(subproof(old_size, leaves, true))
}

fn subproof(m: u64, leaves: &[Hash], known: bool) -> Vec<Hash> {
    let n = leaves.len() as u64;
    if m == n {
        return if known { vec![] } else { vec![root_of(leaves)] };
    }
    let k = largest_pow2_lt(n);
    if m <= k {
        let mut p = subproof(m, &leaves[..k as usize], known);
        p.push(root_of(&leaves[k as usize..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k as usize..], false);
        p.push(root_of(&leaves[..k as usize]));
        p
    }
}

pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: Hash,
    new_root: Hash,
    proof: &[Hash],
) -> Result<()> {
    ensure!(
        old_size > 0 && old_size <= new_size,
        "invalid consistency sizes"
    );
    if old_size == new_size {
        ensure!(
            proof.is_empty() && old_root == new_root,
            "consistency mismatch"
        );
        return Ok(());
    }
    let (got_old, got_new) = verify_sub(old_size, new_size, proof, true, old_root)?;
    ensure!(
        got_old == old_root && got_new == new_root,
        "consistency root mismatch"
    );
    Ok(())
}

fn verify_sub(
    old_size: u64,
    new_size: u64,
    proof: &[Hash],
    known_old: bool,
    old_root: Hash,
) -> Result<(Hash, Hash)> {
    if old_size == new_size {
        if known_old {
            ensure!(proof.is_empty(), "extra consistency nodes");
            return Ok((old_root, old_root));
        }
        ensure!(proof.len() == 1, "truncated or extra consistency proof");
        return Ok((proof[0], proof[0]));
    }
    let (sibling, rest) = proof
        .split_last()
        .ok_or_else(|| anyhow::anyhow!("truncated consistency proof"))?;
    let split = largest_pow2_lt(new_size);
    if old_size <= split {
        let (old, new_left) = verify_sub(old_size, split, rest, known_old, old_root)?;
        Ok((old, node(new_left, *sibling)))
    } else {
        let (old_right, new_right) =
            verify_sub(old_size - split, new_size - split, rest, false, old_root)?;
        Ok((node(*sibling, old_right), node(*sibling, new_right)))
    }
}

pub fn parse_hash(hex_hash: &str) -> Result<Hash> {
    hex::decode(hex_hash)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid hash length"))
}

pub fn encode_path(path: &[Hash]) -> Vec<String> {
    path.iter().map(hex::encode).collect()
}

pub fn decode_path(path: &[String]) -> Result<Vec<Hash>> {
    path.iter().map(|h| parse_hash(h)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::merkle::{leaf, Tree};

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| leaf(&[i as u8])).collect()
    }

    #[test]
    fn inclusion_round_trip_and_reject_forgeries() {
        for n in 1..9 {
            let leaves = leaves(n);
            let mut tree = Tree::default();
            for i in 0..n {
                tree.push(&[i as u8]);
            }
            assert_eq!(root_of(&leaves), tree.root());
            for i in 0..n {
                let proof = inclusion_path(&leaves, i).unwrap();
                verify_inclusion(leaves[i], i as u64, n as u64, &proof, tree.root()).unwrap();
                let mut forged = proof.clone();
                if let Some(first) = forged.first_mut() {
                    first[0] ^= 1;
                    assert!(
                        verify_inclusion(leaves[i], i as u64, n as u64, &forged, tree.root())
                            .is_err()
                    );
                }
                if !proof.is_empty() {
                    assert!(verify_inclusion(
                        leaves[i],
                        i as u64,
                        n as u64,
                        &proof[..proof.len() - 1],
                        tree.root()
                    )
                    .is_err());
                }
            }
        }
    }

    #[test]
    fn consistency_round_trip_and_rollback() {
        let leaves = leaves(7);
        let new_root = root_of(&leaves);
        for old in 1..=7 {
            let old_root = root_of(&leaves[..old]);
            let proof = consistency_path(&leaves, old as u64).unwrap();
            verify_consistency(old as u64, 7, old_root, new_root, &proof).unwrap();
            if old < 7 {
                assert!(verify_consistency(7, old as u64, new_root, old_root, &proof).is_err());
            }
        }
    }
}
