import { isJamV081OrLater, type JamVersion } from '@pbnjam/types'
import { pointToHashRfc9381 } from '../crypto/rfc9381.ts'
import { getRustRingVrfOutputHash } from '../prover/rust-ring-proof-wrapper.ts'
import { getRustThinVrfOutput } from '../prover/rust-thin-vrf-wrapper.ts'

export function getCommitmentFromGamma(gamma: Uint8Array): Uint8Array {
  if (gamma.length !== 32) {
    throw new Error(`Gamma must be 32 bytes, got ${gamma.length}`)
  }

  return pointToHashRfc9381(gamma)
}

export function getBanderoutFromGamma(
  gamma: Uint8Array,
  jamVersion: JamVersion,
): Uint8Array {
  if (isJamV081OrLater(jamVersion)) {
    const thinOutput = getRustThinVrfOutput()
    if (!thinOutput) {
      throw new Error(
        'Seal banderout (v0.8.1) requires the native thin VRF backend',
      )
    }
    return thinOutput(gamma)
  }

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
