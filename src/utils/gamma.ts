import { pointToHashRfc9381 } from '../crypto/rfc9381.ts'
import { getRustRingVrfOutputHash } from '../prover/rust-ring-proof-wrapper.ts'

export function getCommitmentFromGamma(gamma: Uint8Array): Uint8Array {
  if (gamma.length !== 32) {
    throw new Error(`Gamma must be 32 bytes, got ${gamma.length}`)
  }

  return pointToHashRfc9381(gamma)
}

export function getBanderoutFromGamma(gamma: Uint8Array): Uint8Array {
  const fullHash = getCommitmentFromGamma(gamma)
  return fullHash.slice(0, 32)
}

export function getRingVrfOutputHash(signature: Uint8Array): Uint8Array {
  const hashFn = getRustRingVrfOutputHash()
  if (!hashFn) {
    throw new Error('Ring VRF output hash requires the native ring VRF backend')
  }
  return hashFn(signature)
}
