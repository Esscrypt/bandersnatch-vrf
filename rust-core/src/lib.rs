mod batch;
mod padding;
pub mod ietf;
pub mod packed;
pub mod ring;
pub mod ring_v35;

pub use ietf::{derive_thin_vrf_secret_key, prove_ietf_vrf, verify_ietf_vrf};
pub use ring::{
    batch_verify_ring_vrf, compute_ring_commitment, compute_ring_verifier_key, prove_ring_proof,
    verify_ring_vrf, verify_ring_vrf_with_key, RingBatchItemBytes,
};
pub use ring_v35::{
    batch_verify_ring_vrf_v35, compute_ring_commitment_v35, ring_vrf_output_hash_v35,
    verify_ring_vrf_v35,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError(String);

impl CoreError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CoreError {}
