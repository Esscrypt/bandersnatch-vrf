import { readFileSync } from 'node:fs'
import { hexToBytes } from 'viem'
import {
  createNapiRingBackend,
  type RingBackend,
  unwrapSyncBackendResult,
} from '../backends.ts'
import { BANDERSNATCH_VRF_CONFIG } from '../config/bandersnatch-vrf-config.ts'
import { PedersenVRFProver } from '../prover/pedersen.ts'
import type { RingVRFInput } from '../prover/ring-kzg.ts'
import { getRustVerifyRingVrf } from '../prover/rust-ring-proof-wrapper.ts'
import { PedersenVRFVerifier } from './pedersen.ts'

function replaceNullKeyWithPadding(keyBytes: Uint8Array): Uint8Array {
  if (keyBytes.every((b) => b === 0)) {
    return hexToBytes(BANDERSNATCH_VRF_CONFIG.PADDING_POINT)
  }
  return keyBytes
}

function flattenRingKeys(ringKeys: Uint8Array[]): Uint8Array {
  const ringKeysBytes = new Uint8Array(ringKeys.length * 32)
  for (let i = 0; i < ringKeys.length; i++) {
    ringKeysBytes.set(replaceNullKeyWithPadding(ringKeys[i]!), i * 32)
  }
  return ringKeysBytes
}

function flattenRingKeysRaw(ringKeys: Uint8Array[]): Uint8Array {
  const ringKeysBytes = new Uint8Array(ringKeys.length * 32)
  for (let i = 0; i < ringKeys.length; i++) {
    ringKeysBytes.set(ringKeys[i]!, i * 32)
  }
  return ringKeysBytes
}

function assertRingProofNotFullStructure(ringProofBytes: Uint8Array): void {
  if (ringProofBytes.length === 784) {
    console.error(
      '[RingVRFVerifierLegacy] ERROR: ringProof is 784 bytes - full structure, not ring proof only',
    )
    throw new Error(
      'Invalid ring proof: received full 784-byte structure instead of ring proof portion',
    )
  }
}

export class RingVRFVerifierLegacy {
  private readonly backend: RingBackend
  private readonly srsBytes: Uint8Array | null

  constructor(srsFilePath: string)
  constructor(options: { backend: RingBackend })
  constructor(srsFilePathOrOptions: string | { backend: RingBackend }) {
    if (typeof srsFilePathOrOptions === 'object') {
      this.backend = srsFilePathOrOptions.backend
      this.srsBytes = null
      return
    }
    const srsBytes = readFileSync(srsFilePathOrOptions)
    this.srsBytes = srsBytes
    const backend = createNapiRingBackend(srsBytes)
    if (!backend) {
      throw new Error(
        'RingVRFVerifierLegacy requires the native ring VRF backend; build packages/bandersnatch-vrf native bindings',
      )
    }
    this.backend = backend
  }

  async init(): Promise<void> {}

  verifyRaw(
    ringKeys: Uint8Array[],
    input: Uint8Array,
    auxData: Uint8Array,
    signature: Uint8Array,
  ): boolean {
    if (!this.srsBytes) {
      throw new Error('Ring VRF verify (v0.8.1) requires the SRS file')
    }
    const verify = getRustVerifyRingVrf()
    if (!verify) {
      throw new Error(
        'Ring VRF verify (v0.8.1) requires the native ring VRF backend',
      )
    }
    return verify(
      this.srsBytes,
      flattenRingKeysRaw(ringKeys),
      input,
      auxData,
      signature,
    )
  }

  verify(
    ringKeys: Uint8Array[],
    input: RingVRFInput,
    result: {
      gamma: Uint8Array
      proof: {
        pedersenProof: Uint8Array
        ringCommitment: Uint8Array
        ringProof: Uint8Array
      }
    },
    auxData?: Uint8Array,
  ): boolean {
    const pedersenValid = PedersenVRFVerifier.verify(
      input.input,
      result.gamma,
      result.proof.pedersenProof,
      auxData,
    )
    if (!pedersenValid) {
      console.error('[RingVRFVerifierLegacy] Pedersen VRF verification failed')
      return false
    }

    const ringProofBytes = result.proof.ringProof
    assertRingProofNotFullStructure(ringProofBytes)

    const ringKeysBytes = flattenRingKeys(ringKeys)
    const keyCommitmentBytes = PedersenVRFProver.deserialize(
      result.proof.pedersenProof,
    ).Y_bar

    try {
      const prepared = unwrapSyncBackendResult(
        this.backend.prepare(ringKeysBytes),
        'RingBackend.prepare',
      )
      return unwrapSyncBackendResult(
        this.backend.batchVerify(prepared.ring, ringKeys.length, [
          { proof: ringProofBytes, keyCommitment: keyCommitmentBytes },
        ]),
        'RingBackend.batchVerify',
      )
    } catch (error) {
      console.error('[RingVRFVerifierLegacy] backend verify failed', {
        error: error instanceof Error ? error.message : String(error),
      })
      return false
    }
  }

  verifyBatch(
    ringKeys: Uint8Array[],
    entries: Array<{
      input: RingVRFInput
      result: {
        gamma: Uint8Array
        proof: {
          pedersenProof: Uint8Array
          ringCommitment: Uint8Array
          ringProof: Uint8Array
        }
      }
      auxData?: Uint8Array
    }>,
  ): boolean {
    if (entries.length === 0) return true

    const items: Array<{ proof: Uint8Array; keyCommitment: Uint8Array }> = []
    for (const e of entries) {
      const pedersenValid = PedersenVRFVerifier.verify(
        e.input.input,
        e.result.gamma,
        e.result.proof.pedersenProof,
        e.auxData,
      )
      if (!pedersenValid) return false

      const ringProofBytes = e.result.proof.ringProof
      assertRingProofNotFullStructure(ringProofBytes)
      items.push({
        proof: ringProofBytes,
        keyCommitment: PedersenVRFProver.deserialize(
          e.result.proof.pedersenProof,
        ).Y_bar,
      })
    }

    try {
      const prepared = unwrapSyncBackendResult(
        this.backend.prepare(flattenRingKeys(ringKeys)),
        'RingBackend.prepare',
      )
      return unwrapSyncBackendResult(
        this.backend.batchVerify(prepared.ring, ringKeys.length, items),
        'RingBackend.batchVerify',
      )
    } catch (error) {
      console.error('[RingVRFVerifierLegacy] backend batch verify failed', {
        error: error instanceof Error ? error.message : String(error),
      })
      return false
    }
  }
}
