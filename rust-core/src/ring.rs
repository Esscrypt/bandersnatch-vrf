use ark_vrf_latest::reexports::ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_vrf_latest::suites::bandersnatch::{
    AffinePoint, BandersnatchSha512Ell2, Input, Output, PcsParams, Public, RingProof, RingSetup,
    Secret, VrfIo,
};

use crate::CoreError;

const KEY_SIZE: usize = 32;
const SECRET_KEY_SIZE: usize = 32;

fn split_signature(signature: &[u8]) -> Result<(Output, RingProof), CoreError> {
    let mut cursor = signature;
    let output = Output::deserialize_compressed(&mut cursor)
        .map_err(|e| CoreError::new(format!("Failed to deserialize output: {e:?}")))?;
    let proof = RingProof::deserialize_compressed(&mut cursor)
        .map_err(|e| CoreError::new(format!("Failed to deserialize ring proof: {e:?}")))?;
    Ok((output, proof))
}

fn deserialize_output_unchecked(signature: &[u8]) -> Result<Output, CoreError> {
    let mut cursor = signature;
    Output::deserialize_compressed_unchecked(&mut cursor)
        .map_err(|e| CoreError::new(format!("Failed to deserialize output: {e:?}")))
}

fn load_setup(srs: &[u8], ring_size: usize) -> Result<RingSetup, CoreError> {
    let pcs_params = PcsParams::deserialize_uncompressed_unchecked(&mut &srs[..])
        .map_err(|e| CoreError::new(format!("Failed to deserialize SRS: {e:?}")))?;
    RingSetup::from_pcs_params(ring_size, pcs_params)
        .map_err(|e| CoreError::new(format!("Failed to build ring setup: {e:?}")))
}

fn parse_ring_keys(ring_keys: &[u8]) -> Result<Vec<AffinePoint>, CoreError> {
    if ring_keys.len() % KEY_SIZE != 0 {
        return Err(CoreError::new("Invalid ring keys length"));
    }
    let padding = RingSetup::padding_point();
    let mut keys = Vec::with_capacity(ring_keys.len() / KEY_SIZE);
    for chunk in ring_keys.chunks_exact(KEY_SIZE) {
        let key = if chunk.iter().all(|&b| b == 0) {
            padding
        } else {
            AffinePoint::deserialize_compressed(chunk).unwrap_or(padding)
        };
        keys.push(key);
    }
    Ok(keys)
}

fn parse_ring_count(ring_keys: &[u8]) -> Result<usize, CoreError> {
    if ring_keys.len() % KEY_SIZE != 0 {
        return Err(CoreError::new("Invalid ring keys length"));
    }
    Ok(ring_keys.len() / KEY_SIZE)
}

pub fn ring_vrf_output_hash(signature: &[u8]) -> Result<Vec<u8>, CoreError> {
    let output = deserialize_output_unchecked(signature)?;
    Ok(output.hash::<32>().to_vec())
}

pub fn prove_ring_vrf(
    srs: &[u8],
    ring_keys: &[u8],
    secret_key: &[u8],
    input_data: &[u8],
    aux_data: &[u8],
    prover_index: u32,
) -> Result<Vec<u8>, CoreError> {
    let setup = load_setup(srs, parse_ring_count(ring_keys)?)?;
    let pks = parse_ring_keys(ring_keys)?;
    if prover_index as usize >= pks.len() {
        return Err(CoreError::new("Prover index out of range"));
    }
    if secret_key.len() != SECRET_KEY_SIZE {
        return Err(CoreError::new(format!(
            "Secret key must be {SECRET_KEY_SIZE} bytes"
        )));
    }
    let secret = Secret::deserialize_compressed(&mut &secret_key[..])
        .map_err(|e| CoreError::new(format!("Failed to deserialize secret key: {e:?}")))?;
    let input = Input::new(input_data).ok_or_else(|| CoreError::new("Failed to hash input"))?;
    let prover_key = setup
        .prover_key(&pks)
        .map_err(|e| CoreError::new(format!("Failed to build prover key: {e:?}")))?;
    let ring_prover = setup.ring_prover(prover_key, prover_index as usize);
    let io = secret.vrf_io(input);
    let proof = <Secret as ark_vrf_latest::ring::Prover<BandersnatchSha512Ell2>>::prove(
        &secret,
        [io],
        aux_data,
        &ring_prover,
    );

    let mut out = Vec::new();
    io.output
        .serialize_compressed(&mut out)
        .map_err(|e| CoreError::new(format!("Failed to serialize output: {e:?}")))?;
    proof
        .serialize_compressed(&mut out)
        .map_err(|e| CoreError::new(format!("Failed to serialize ring proof: {e:?}")))?;
    Ok(out)
}

pub fn compute_ring_commitment(
    srs: &[u8],
    ring_keys: &[u8],
    capacity: u32,
) -> Result<Vec<u8>, CoreError> {
    let capacity = if capacity == 0 {
        parse_ring_count(ring_keys)?
    } else {
        capacity as usize
    };
    let setup = load_setup(srs, capacity)?;
    let pks = parse_ring_keys(ring_keys)?;
    let verifier_key = setup
        .verifier_key(&pks)
        .map_err(|e| CoreError::new(format!("Failed to build verifier key: {e:?}")))?;
    let commitment = verifier_key.commitment();
    let mut out = Vec::new();
    commitment
        .serialize_compressed(&mut out)
        .map_err(|e| CoreError::new(format!("Failed to serialize commitment: {e:?}")))?;
    Ok(out)
}

pub fn verify_ring_vrf(
    srs: &[u8],
    ring_keys: &[u8],
    input_data: &[u8],
    aux_data: &[u8],
    signature: &[u8],
) -> Result<bool, CoreError> {
    let (output, proof) = split_signature(signature)?;
    let setup = load_setup(srs, parse_ring_count(ring_keys)?)?;
    let pks = parse_ring_keys(ring_keys)?;
    let verifier_key = setup
        .verifier_key(&pks)
        .map_err(|e| CoreError::new(format!("Failed to build verifier key: {e:?}")))?;
    let verifier = setup.ring_verifier(verifier_key);
    let input = Input::new(input_data).ok_or_else(|| CoreError::new("Failed to hash input"))?;
    let io = VrfIo { input, output };
    Ok(<Public as ark_vrf_latest::ring::Verifier<BandersnatchSha512Ell2>>::verify(
        io, aux_data, &proof, &verifier,
    )
    .is_ok())
}

pub fn batch_verify_ring_vrf(
    srs: &[u8],
    ring_keys: &[u8],
    entries: &[(Vec<u8>, Vec<u8>, Vec<u8>)],
) -> Result<bool, CoreError> {
    if entries.is_empty() {
        return Ok(true);
    }
    let setup = load_setup(srs, parse_ring_count(ring_keys)?)?;
    let pks = parse_ring_keys(ring_keys)?;
    let verifier_key = setup
        .verifier_key(&pks)
        .map_err(|e| CoreError::new(format!("Failed to build verifier key: {e:?}")))?;
    let verifier = setup.ring_verifier(verifier_key);

    for (input_data, aux_data, signature) in entries {
        let (output, proof) = split_signature(signature)?;
        let input = Input::new(input_data).ok_or_else(|| CoreError::new("Failed to hash input"))?;
        let io = VrfIo { input, output };
        if <Public as ark_vrf_latest::ring::Verifier<BandersnatchSha512Ell2>>::verify(
            io, aux_data, &proof, &verifier,
        )
        .is_err()
        {
            return Ok(false);
        }
    }
    Ok(true)
}
