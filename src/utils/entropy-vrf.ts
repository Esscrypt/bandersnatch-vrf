import { BandersnatchCurve } from '@pbnjam/bandersnatch'
import {
  getBanderoutFromGamma,
  IETFVRFProver,
  type IETFVRFVerifier,
  type IETFVRFVerifierWasm,
} from '@pbnjam/bandersnatch-vrf'
import {
  isJamV081OrLater,
  type JamVersion,
  type Safe,
  safeError,
  safeResult,
} from '@pbnjam/types'
import { bytesToHex } from 'viem'
import {
  getRustProveThinVrf,
  getRustThinVrfOutput,
  getRustVerifyThinVrf,
} from '../prover/rust-thin-vrf-wrapper.ts'
import { getCommitmentFromGamma } from './gamma.ts'

const XENTROPY = new TextEncoder().encode('jam_entropy')

export function generateEntropyVRFSignature(
  validatorSecretKey: Uint8Array,
  sealOutput: Uint8Array,
  jamVersion: JamVersion,
): Safe<{
  signature: Uint8Array
  banderoutResult: Uint8Array
}> {
  if (validatorSecretKey.length !== 32) {
    return safeError(new Error('Validator secret key must be 32 bytes'))
  }

  if (sealOutput.length !== 32) {
    return safeError(new Error('Seal output must be 32 bytes'))
  }

  const context = new Uint8Array(XENTROPY.length + sealOutput.length)
  let offset = 0
  context.set(XENTROPY, offset)
  offset += XENTROPY.length
  context.set(sealOutput, offset)

  if (jamVersion && isJamV081OrLater(jamVersion)) {
    const proveThin = getRustProveThinVrf()
    if (!proveThin) {
      return safeError(
        new Error('Entropy VRF (v0.8.1) requires the native thin VRF backend'),
      )
    }
    const thinProof = proveThin(
      validatorSecretKey,
      context,
      new Uint8Array(0),
    )
    if (thinProof.length !== 96) {
      console.warn('Thin VRF signature has unexpected length', {
        expected: 96,
        actual: thinProof.length,
      })
    }
    const thinOutput = getRustThinVrfOutput()
    if (!thinOutput) {
      return safeError(
        new Error('Entropy VRF (v0.8.1) requires the native thin VRF backend'),
      )
    }
    const banderoutResult = thinOutput(thinProof.slice(0, 32))
    return safeResult({ signature: thinProof, banderoutResult })
  }

  const vrfResult = IETFVRFProver.prove(
    validatorSecretKey,
    context,
    new Uint8Array(0),
  )

  if (vrfResult.proof.length !== 96) {
    console.warn('IETF VRF signature has unexpected length', {
      expected: 96,
      actual: vrfResult.proof.length,
    })
  }

  const banderoutResult = getBanderoutFromGamma(vrfResult.gamma, jamVersion)

  return safeResult({
    signature: vrfResult.proof,
    banderoutResult,
  })
}

export function verifyEntropyVRFSignature(
  validatorPublicKey: Uint8Array,
  signature: Uint8Array,
  sealOutput: Uint8Array,
  verifier: IETFVRFVerifier | IETFVRFVerifierWasm,
  jamVersion: JamVersion,
): Safe<boolean> {
  if (validatorPublicKey.length !== 32) {
    return safeError(new Error('Validator public key must be 32 bytes'))
  }

  if (signature.length !== 96) {
    return safeError(new Error('IETF VRF signature must be 96 bytes'))
  }

  if (sealOutput.length !== 32) {
    return safeError(new Error('Seal output must be 32 bytes'))
  }

  const context = new Uint8Array(XENTROPY.length + sealOutput.length)
  let offset = 0
  context.set(XENTROPY, offset)
  offset += XENTROPY.length
  context.set(sealOutput, offset)

  if (jamVersion && isJamV081OrLater(jamVersion)) {
    const verifyThin = getRustVerifyThinVrf()
    if (!verifyThin) {
      return safeError(
        new Error('Entropy VRF (v0.8.1) requires the native thin VRF backend'),
      )
    }
    try {
      return safeResult(
        verifyThin(validatorPublicKey, context, signature, new Uint8Array(0)),
      )
    } catch (error) {
      return safeError(
        error instanceof Error ? error : new Error(String(error)),
      )
    }
  }

  let isValid: boolean
  try {
    isValid = verifier.verify(
      validatorPublicKey,
      context,
      signature,
      new Uint8Array(0),
    )
  } catch (error) {
    console.error('Entropy VRF signature verification failed', {
      error: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
      publicKeyHex: bytesToHex(validatorPublicKey),
      contextHex: bytesToHex(context),
      signatureHex: bytesToHex(signature),
    })

    return safeError(new Error('verifyEntropyVRFSignature error'))
  }

  if (!isValid) {
    console.error('Entropy VRF signature verification failed', {
      publicKeyHex: bytesToHex(validatorPublicKey),
      contextHex: bytesToHex(context),
      signatureHex: bytesToHex(signature),
    })
  }

  return safeResult(isValid)
}

export function banderout(
  sealSignature: Uint8Array,
  jamVersion: JamVersion,
): Safe<Uint8Array> {
  if (sealSignature.length !== 96) {
    return safeError(new Error('Seal signature must be 96 bytes'))
  }

  if (jamVersion && isJamV081OrLater(jamVersion)) {
    const thinVrfOutput = getRustThinVrfOutput()
    if (!thinVrfOutput) {
      return safeError(
        new Error(
          'Seal banderout (v0.8.1) requires the native thin VRF backend',
        ),
      )
    }
    try {
      return safeResult(thinVrfOutput(sealSignature.slice(0, 32)))
    } catch (error) {
      return safeError(
        error instanceof Error ? error : new Error(String(error)),
      )
    }
  }

  const gammaFromProof = sealSignature.slice(0, 32)

  const gammaPoint = BandersnatchCurve.bytesToPoint(gammaFromProof)
  const gamma = BandersnatchCurve.pointToBytes(gammaPoint)

  const vrfOutputHash = getCommitmentFromGamma(gamma)

  const banderoutResult = vrfOutputHash.slice(0, 32)

  return safeResult(banderoutResult)
}
