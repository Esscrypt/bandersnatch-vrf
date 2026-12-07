mod batch;
mod padding;
pub mod ietf;
pub mod packed;
pub mod ring;
pub mod ring_legacy;

pub use ietf::{derive_thin_vrf_secret_key, prove_ietf_vrf, verify_ietf_vrf};
pub use ring::{
    batch_verify_ring_vrf, compute_ring_commitment, prove_ring_vrf, ring_vrf_output_hash,
    verify_ring_vrf,
};
pub use ring_legacy::RingBatchItemBytes;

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
