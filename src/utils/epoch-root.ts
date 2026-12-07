import type { Safe } from '@pbnjam/types'
import { safeError, safeResult } from '@pbnjam/types'
import type { RingVRFProverLegacy, RingVRFProverWasm } from '../prover/index.ts'

type RingRootProver = RingVRFProverWasm | RingVRFProverLegacy

function validateRingRoot(ringRoot: Uint8Array | undefined): Safe<Uint8Array> {
  if (!ringRoot || ringRoot.length !== 144) {
    return safeError(
      new Error(
        `Ring root must be 144 bytes (FixedColumnsCommitted), got ${ringRoot?.length ?? 0}`,
      ),
    )
  }

  return safeResult(ringRoot)
}

export function getRingRoot(
  bandersnatchKeys: Uint8Array[],
  prover: RingRootProver,
): Safe<Uint8Array> {
  if (bandersnatchKeys.length === 0) {
    return safeError(new Error('Cannot create ring root from empty key set'))
  }

  try {
    return validateRingRoot(prover.computeRingCommitment(bandersnatchKeys))
  } catch (error) {
    return safeError(
      error instanceof Error
        ? error
        : new Error(`Failed to compute ring commitment: ${String(error)}`),
    )
  }
}

export function getRingRootLegacy(
  bandersnatchKeys: Uint8Array[],
  prover: RingRootProver,
): Safe<Uint8Array> {
  if (bandersnatchKeys.length === 0) {
    return safeError(new Error('Cannot create ring root from empty key set'))
  }

  try {
    const ringRoot =
      'computeRingCommitmentLegacy' in prover
        ? prover.computeRingCommitmentLegacy(bandersnatchKeys)
        : prover.computeRingCommitment(bandersnatchKeys)
    return validateRingRoot(ringRoot)
  } catch (error) {
    return safeError(
      error instanceof Error
        ? error
        : new Error(`Failed to compute ring commitment: ${String(error)}`),
    )
  }
}
