use anyhow::Result;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Signature algorithms understood by this build.
/// `MlDsa65` is reserved so receipts and checkpoints can name the future suite
/// without changing the enum shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlg {
    Ed25519,
    MlDsa65,
}

impl SignatureAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
    pub fn parse(alg: &str) -> Result<Self> {
        reject_unknown_alg(alg)?;
        match alg {
            "ed25519" => Ok(Self::Ed25519),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            #[cfg(feature = "pq-preview")]
            "ml-dsa-65-preview" => {
                anyhow::bail!("ml-dsa-65-preview is a test adapter and is not a receipt algorithm")
            }
            other => anyhow::bail!("unknown signature algorithm {other}"),
        }
    }
}

/// Signature boundary for checkpoint and Ciphra envelopes.
/// v0.1/v0.2 production checkpoints remain Ed25519.
pub trait CheckpointSigner: Send + Sync {
    fn sig_alg(&self) -> &'static str;
    fn sign(&self, message: &[u8]) -> Vec<u8>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()>;
}

pub struct Ed25519Signer {
    key: SigningKey,
}

impl Zeroize for Ed25519Signer {
    fn zeroize(&mut self) {
        let wiped = SigningKey::from_bytes(&[0u8; 32]);
        let previous = std::mem::replace(&mut self.key, wiped);
        drop(previous);
    }
}

impl Drop for Ed25519Signer {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519Signer {}

impl Ed25519Signer {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
}

impl CheckpointSigner for Ed25519Signer {
    fn sig_alg(&self) -> &'static str {
        "ed25519"
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).to_bytes().to_vec()
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let sig = Signature::from_slice(signature)?;
        self.key
            .verifying_key()
            .verify_strict(message, &sig)
            .map_err(Into::into)
    }
}

pub struct Ed25519Verifier {
    key: VerifyingKey,
}

impl Ed25519Verifier {
    pub fn new(key: VerifyingKey) -> Self {
        Self { key }
    }
}

impl CheckpointSigner for Ed25519Verifier {
    fn sig_alg(&self) -> &'static str {
        "ed25519"
    }
    fn sign(&self, _message: &[u8]) -> Vec<u8> {
        Vec::new()
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let sig = Signature::from_slice(signature)?;
        self.key.verify_strict(message, &sig).map_err(Into::into)
    }
}

/// Deterministic test adapter for the ML-DSA-65 envelope.
/// This is not ML-DSA and provides no post-quantum security.
#[cfg(feature = "pq-preview")]
pub struct PreviewMlDsa65 {
    seed: [u8; 32],
}

#[cfg(feature = "pq-preview")]
impl PreviewMlDsa65 {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }
}

#[cfg(feature = "pq-preview")]
impl CheckpointSigner for PreviewMlDsa65 {
    fn sig_alg(&self) -> &'static str {
        "ml-dsa-65-preview"
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        blake3::derive_key("wardgate pq-preview ml-dsa-65", &{
            let mut input = self.seed.to_vec();
            input.extend_from_slice(message);
            input
        })
        .to_vec()
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        anyhow::ensure!(
            self.sign(message) == signature,
            "preview signature mismatch"
        );
        Ok(())
    }
}

pub fn reject_unknown_alg(alg: &str) -> Result<()> {
    match alg {
        "ed25519" => Ok(()),
        #[cfg(feature = "pq-preview")]
        "ml-dsa-65-preview" => Ok(()),
        "ml-dsa-65" => anyhow::bail!(
            "ml-dsa-65 is reserved for a future audited crate; this build cannot verify it"
        ),
        other => anyhow::bail!("unknown signature algorithm {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_production_mldsa_until_crate_lands() {
        assert!(reject_unknown_alg("ed25519").is_ok());
        assert!(reject_unknown_alg("ml-dsa-65").is_err());
        assert!(reject_unknown_alg("rsa").is_err());
        assert_eq!(SignatureAlg::Ed25519.as_str(), "ed25519");
        assert_eq!(SignatureAlg::MlDsa65.as_str(), "ml-dsa-65");
        assert_eq!(
            SignatureAlg::parse("ed25519").unwrap(),
            SignatureAlg::Ed25519
        );
        assert!(SignatureAlg::parse("ml-dsa-65").is_err());
    }
    #[cfg(feature = "pq-preview")]
    #[test]
    fn preview_adapter_is_deterministic_and_not_mldsa() {
        let signer = PreviewMlDsa65::from_seed([7; 32]);
        let sig = signer.sign(b"checkpoint");
        signer.verify(b"checkpoint", &sig).unwrap();
        assert_eq!(signer.sig_alg(), "ml-dsa-65-preview");
        assert!(signer.verify(b"other", &sig).is_err());
    }
}
