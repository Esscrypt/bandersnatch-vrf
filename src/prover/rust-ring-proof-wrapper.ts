import { loadRingProofNative } from './native-loader.ts'

const KEY_SIZE = 32
const SECRET_KEY_SIZE = 32
const BLINDING_FACTOR_SIZE = 32
export const RING_COMMITMENT_SIZE = 144

export interface ComputeRingCommitmentInputs {
  srsBytes: Uint8Array
  ringKeysBytes: Uint8Array
}

export function validateComputeRingCommitmentInputs(
  inputs: ComputeRingCommitmentInputs,
): void {
  if (!inputs.srsBytes.length) {
    throw new Error('SRS bytes cannot be empty')
  }
  if (inputs.ringKeysBytes.length % KEY_SIZE !== 0) {
    throw new Error(
      `Invalid ring keys length: expected multiple of ${KEY_SIZE}, got ${inputs.ringKeysBytes.length}`,
    )
  }
}

export function serializeCommitmentToOutput(
  commitmentBytes: Buffer | Uint8Array,
): Uint8Array {
  const out = new Uint8Array(commitmentBytes)
  if (out.length !== RING_COMMITMENT_SIZE) {
    throw new Error(
      `Invalid ring commitment length: expected ${RING_COMMITMENT_SIZE}, got ${out.length}`,
    )
  }
  return out
}

export interface ProveRingProofInputs {
  srsBytes: Uint8Array
  ringKeysBytes: Uint8Array
  blindingFactorBytes: Uint8Array
  proverIndex: number
}

export function validateProveRingProofInputs(
  inputs: ProveRingProofInputs,
): void {
  if (!inputs.srsBytes.length) {
    throw new Error('SRS bytes cannot be empty')
  }
  if (inputs.ringKeysBytes.length % KEY_SIZE !== 0) {
    throw new Error(
      `Invalid ring keys length: expected multiple of ${KEY_SIZE}, got ${inputs.ringKeysBytes.length}`,
    )
  }
  const numKeys = inputs.ringKeysBytes.length / KEY_SIZE
  if (inputs.proverIndex < 0 || inputs.proverIndex >= numKeys) {
    throw new Error(
      `Prover index out of bounds: proverIndex=${inputs.proverIndex}, numKeys=${numKeys}`,
    )
  }
  if (inputs.blindingFactorBytes.length !== BLINDING_FACTOR_SIZE) {
    throw new Error(
      `Blinding factor must be ${BLINDING_FACTOR_SIZE} bytes, got ${inputs.blindingFactorBytes.length}`,
    )
  }
}

export interface ProveRingVrfInputs {
  srsBytes: Uint8Array
  ringKeysBytes: Uint8Array
  secretKeyBytes: Uint8Array
  inputBytes: Uint8Array
  auxData: Uint8Array
  proverIndex: number
}

export function validateProveRingVrfInputs(inputs: ProveRingVrfInputs): void {
  if (!inputs.srsBytes.length) {
    throw new Error('SRS bytes cannot be empty')
  }
  if (!inputs.ringKeysBytes.length) {
    throw new Error('Ring keys cannot be empty')
  }
  if (inputs.ringKeysBytes.length % KEY_SIZE !== 0) {
    throw new Error(
      `Invalid ring keys length: expected multiple of ${KEY_SIZE}, got ${inputs.ringKeysBytes.length}`,
    )
  }
  const numKeys = inputs.ringKeysBytes.length / KEY_SIZE
  if (inputs.proverIndex < 0 || inputs.proverIndex >= numKeys) {
    throw new Error(
      `Prover index out of bounds: proverIndex=${inputs.proverIndex}, numKeys=${numKeys}`,
    )
  }
  if (inputs.secretKeyBytes.length !== SECRET_KEY_SIZE) {
    throw new Error(
      `Secret key must be ${SECRET_KEY_SIZE} bytes, got ${inputs.secretKeyBytes.length}`,
    )
  }
}

export function serializeProofToOutput(
  proofBytes: Buffer | Uint8Array,
): Uint8Array {
  return new Uint8Array(proofBytes)
}

const KEY_COMMITMENT_SIZE = 32

export interface VerifyRingVrfInputs {
  srsBytes: Uint8Array
  proofBytes: Uint8Array
  ringKeysBytes: Uint8Array
  keyCommitmentBytes: Uint8Array
}

export function validateVerifyRingVrfInputs(inputs: VerifyRingVrfInputs): void {
  if (!inputs.srsBytes.length) {
    throw new Error('SRS bytes cannot be empty')
  }
  if (!inputs.proofBytes.length) {
    throw new Error('Proof bytes cannot be empty')
  }
  if (inputs.ringKeysBytes.length % KEY_SIZE !== 0) {
    throw new Error(
      `Invalid ring keys length: expected multiple of ${KEY_SIZE}, got ${inputs.ringKeysBytes.length}`,
    )
  }
  if (inputs.keyCommitmentBytes.length !== KEY_COMMITMENT_SIZE) {
    throw new Error(
      `Key commitment must be ${KEY_COMMITMENT_SIZE} bytes, got ${inputs.keyCommitmentBytes.length}`,
    )
  }
}

export type ProveRingProofLegacyRust = (
  srsBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
  blindingFactorBytes: Uint8Array,
  proverIndex: number,
) => Uint8Array

let rustProveRingProofLegacy: ProveRingProofLegacyRust | null = null

export type VerifyRingVrfLegacyRust = (
  srsBytes: Uint8Array,
  proofBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
  keyCommitmentBytes: Uint8Array,
) => boolean

export type ComputeRingCommitmentLegacyRust = (
  srsBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
) => Uint8Array

export type ComputeRingVerifierKeyLegacyRust = (
  srsBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
) => Uint8Array

export type VerifyRingVrfWithKeyLegacyRust = (
  vkBytes: Uint8Array,
  proofBytes: Uint8Array,
  keyCommitmentBytes: Uint8Array,
  ringSize: number,
) => boolean

export interface RingBatchItem {
  proofBytes: Uint8Array
  keyCommitmentBytes: Uint8Array
}

export type BatchVerifyRingVrfLegacyRust = (
  vkBytes: Uint8Array,
  ringSize: number,
  items: RingBatchItem[],
) => boolean

export type ProveRingVrfRust = (
  srsBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
  secretKeyBytes: Uint8Array,
  inputBytes: Uint8Array,
  auxData: Uint8Array,
  proverIndex: number,
) => Uint8Array

export type ComputeRingCommitmentRust = (
  srsBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
  capacity: number,
) => Uint8Array

export type VerifyRingVrfRust = (
  srsBytes: Uint8Array,
  ringKeysBytes: Uint8Array,
  inputBytes: Uint8Array,
  auxData: Uint8Array,
  signatureBytes: Uint8Array,
) => boolean

export type RingVrfOutputHashRust = (
  signatureBytes: Uint8Array,
) => Uint8Array

let rustVerifyRingVrfLegacy: VerifyRingVrfLegacyRust | null = null
let rustComputeRingCommitmentLegacy: ComputeRingCommitmentLegacyRust | null = null
let rustComputeRingVerifierKeyLegacy: ComputeRingVerifierKeyLegacyRust | null = null
let rustVerifyRingVrfWithKeyLegacy: VerifyRingVrfWithKeyLegacyRust | null = null
let rustBatchVerifyRingVrfLegacy: BatchVerifyRingVrfLegacyRust | null = null
let rustProveRingVrf: ProveRingVrfRust | null = null
let rustComputeRingCommitment: ComputeRingCommitmentRust | null = null
let rustVerifyRingVrf: VerifyRingVrfRust | null = null
let rustRingVrfOutputHash: RingVrfOutputHashRust | null = null

try {
  const native = loadRingProofNative()
  if (native?.proveRingProofLegacy) {
    const fn = native.proveRingProofLegacy
    rustProveRingProofLegacy = (
      srsBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
      blindingFactorBytes: Uint8Array,
      proverIndex: number,
    ): Uint8Array => {
      validateProveRingProofInputs({
        srsBytes,
        ringKeysBytes,
        blindingFactorBytes,
        proverIndex,
      })
      const out = fn(
        Buffer.from(srsBytes),
        Buffer.from(ringKeysBytes),
        Buffer.from(blindingFactorBytes),
        proverIndex,
      )
      return serializeProofToOutput(out)
    }
  }
  if (native?.verifyRingVrfLegacy) {
    const fn = native.verifyRingVrfLegacy
    rustVerifyRingVrfLegacy = (
      srsBytes: Uint8Array,
      proofBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
      keyCommitmentBytes: Uint8Array,
    ): boolean => {
      validateVerifyRingVrfInputs({
        srsBytes,
        proofBytes,
        ringKeysBytes,
        keyCommitmentBytes,
      })
      return fn(
        Buffer.from(srsBytes),
        Buffer.from(proofBytes),
        Buffer.from(ringKeysBytes),
        Buffer.from(keyCommitmentBytes),
      )
    }
  }
  if (native?.computeRingCommitmentLegacy) {
    const fn = native.computeRingCommitmentLegacy
    rustComputeRingCommitmentLegacy = (
      srsBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
    ): Uint8Array => {
      validateComputeRingCommitmentInputs({ srsBytes, ringKeysBytes })
      const out = fn(
        Buffer.from(srsBytes),
        Buffer.from(ringKeysBytes),
      )
      return serializeCommitmentToOutput(out)
    }
  }
  if (native?.computeRingVerifierKeyLegacy) {
    const fn = native.computeRingVerifierKeyLegacy
    rustComputeRingVerifierKeyLegacy = (
      srsBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
    ): Uint8Array => {
      validateComputeRingCommitmentInputs({ srsBytes, ringKeysBytes })
      return new Uint8Array(
        fn(Buffer.from(srsBytes), Buffer.from(ringKeysBytes)),
      )
    }
  }
  if (native?.verifyRingVrfWithKeyLegacy) {
    const fn = native.verifyRingVrfWithKeyLegacy
    rustVerifyRingVrfWithKeyLegacy = (
      vkBytes: Uint8Array,
      proofBytes: Uint8Array,
      keyCommitmentBytes: Uint8Array,
      ringSize: number,
    ): boolean => {
      return fn(
        Buffer.from(vkBytes),
        Buffer.from(proofBytes),
        Buffer.from(keyCommitmentBytes),
        ringSize,
      )
    }
  }
  if (native?.batchVerifyRingVrfLegacy) {
    const fn = native.batchVerifyRingVrfLegacy
    rustBatchVerifyRingVrfLegacy = (
      vkBytes: Uint8Array,
      ringSize: number,
      items: RingBatchItem[],
    ): boolean => {
      return fn(
        Buffer.from(vkBytes),
        ringSize,
        items.map((it) => ({
          proofBytes: Buffer.from(it.proofBytes),
          keyCommitmentBytes: Buffer.from(it.keyCommitmentBytes),
        })),
      )
    }
  }
  if (native?.proveRingVrf) {
    const fn = native.proveRingVrf
    rustProveRingVrf = (
      srsBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
      secretKeyBytes: Uint8Array,
      inputBytes: Uint8Array,
      auxData: Uint8Array,
      proverIndex: number,
    ): Uint8Array => {
      validateProveRingVrfInputs({
        srsBytes,
        ringKeysBytes,
        secretKeyBytes,
        inputBytes,
        auxData,
        proverIndex,
      })
      return new Uint8Array(
        fn(
          Buffer.from(srsBytes),
          Buffer.from(ringKeysBytes),
          Buffer.from(secretKeyBytes),
          Buffer.from(inputBytes),
          Buffer.from(auxData),
          proverIndex,
        ),
      )
    }
  }
  if (native?.computeRingCommitment) {
    const fn = native.computeRingCommitment
    rustComputeRingCommitment = (
      srsBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
      capacity: number,
    ): Uint8Array => {
      validateComputeRingCommitmentInputs({ srsBytes, ringKeysBytes })
      return serializeCommitmentToOutput(
        fn(Buffer.from(srsBytes), Buffer.from(ringKeysBytes), capacity),
      )
    }
  }
  if (native?.verifyRingVrf) {
    const fn = native.verifyRingVrf
    rustVerifyRingVrf = (
      srsBytes: Uint8Array,
      ringKeysBytes: Uint8Array,
      inputBytes: Uint8Array,
      auxData: Uint8Array,
      signatureBytes: Uint8Array,
    ): boolean => {
      return fn(
        Buffer.from(srsBytes),
        Buffer.from(ringKeysBytes),
        Buffer.from(inputBytes),
        Buffer.from(auxData),
        Buffer.from(signatureBytes),
      )
    }
  }
  if (native?.ringVrfOutputHash) {
    const fn = native.ringVrfOutputHash
    rustRingVrfOutputHash = (signatureBytes: Uint8Array): Uint8Array => {
      return new Uint8Array(fn(Buffer.from(signatureBytes)))
    }
  }
} catch {}

export function getRustProveRingProofLegacy(): ProveRingProofLegacyRust | null {
  return rustProveRingProofLegacy
}

export function isRustRingProofAvailable(): boolean {
  return rustProveRingProofLegacy !== null
}

export function getRustVerifyRingVrfLegacy(): VerifyRingVrfLegacyRust | null {
  return rustVerifyRingVrfLegacy
}

export function isRustVerifyRingVrfLegacyAvailable(): boolean {
  return rustVerifyRingVrfLegacy !== null
}

export function getRustComputeRingCommitmentLegacy(): ComputeRingCommitmentLegacyRust | null {
  return rustComputeRingCommitmentLegacy
}

export function isRustComputeRingCommitmentLegacyAvailable(): boolean {
  return rustComputeRingCommitmentLegacy !== null
}

export function getRustComputeRingVerifierKeyLegacy(): ComputeRingVerifierKeyLegacyRust | null {
  return rustComputeRingVerifierKeyLegacy
}

export function getRustVerifyRingVrfWithKeyLegacy(): VerifyRingVrfWithKeyLegacyRust | null {
  return rustVerifyRingVrfWithKeyLegacy
}

export function getRustBatchVerifyRingVrfLegacy(): BatchVerifyRingVrfLegacyRust | null {
  return rustBatchVerifyRingVrfLegacy
}

export function getRustProveRingVrf(): ProveRingVrfRust | null {
  return rustProveRingVrf
}

export function getRustComputeRingCommitment(): ComputeRingCommitmentRust | null {
  return rustComputeRingCommitment
}

export function getRustVerifyRingVrf(): VerifyRingVrfRust | null {
  return rustVerifyRingVrf
}

export function getRustRingVrfOutputHash(): RingVrfOutputHashRust | null {
  return rustRingVrfOutputHash
}
