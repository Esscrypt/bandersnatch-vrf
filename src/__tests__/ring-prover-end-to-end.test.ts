import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, test } from 'bun:test'
import { bytesToHex, hexToBytes } from 'viem'
import { RingVRFProverLegacy } from '../prover/ring-kzg-legacy.ts'
import { RingVRFVerifierLegacy } from '../verifier/ring-legacy.ts'

const SRS_PATH = join(__dirname, '../../test-data/srs/zcash-srs-2-11-uncompressed.bin')
const VECTORS_PATH = join(__dirname, './vectors/bandersnatch_sha-512_ell2_ring.json')

const vectors = JSON.parse(readFileSync(VECTORS_PATH, 'utf8')) as Array<{
  sk: string
  pk: string
  alpha: string
  ad: string
  ring_pks: string
}>

function splitRing(ringPks: string): Uint8Array[] {
  const bytes = hexToBytes(`0x${ringPks}`)
  const keys: Uint8Array[] = []
  for (let i = 0; i < bytes.length; i += 32) {
    keys.push(bytes.slice(i, i + 32))
  }
  return keys
}

describe('ring prover', () => {
  test('proves a signature the verifier accepts', () => {
    const vector = vectors[0]!
    const ringKeys = splitRing(vector.ring_pks)
    const proverIndex = ringKeys.findIndex(
      (key) => bytesToHex(key) === `0x${vector.pk}`,
    )
    expect(proverIndex).toBeGreaterThanOrEqual(0)

    const prover = new RingVRFProverLegacy(SRS_PATH)
    const verifier = new RingVRFVerifierLegacy(SRS_PATH)
    const input = hexToBytes(`0x${vector.alpha}`)
    const auxData = hexToBytes(`0x${vector.ad}`)

    const result = prover.proveRaw(hexToBytes(`0x${vector.sk}`), {
      input,
      auxData,
      ringKeys,
      proverIndex,
    })

    expect(result.signature.length).toBe(784)
    expect(bytesToHex(result.output)).toBe(
      bytesToHex(result.signature.slice(0, 32)),
    )
    expect(verifier.verifyRaw(ringKeys, input, auxData, result.signature)).toBe(
      true,
    )
  })
})
