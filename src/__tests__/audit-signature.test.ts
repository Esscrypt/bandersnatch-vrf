import { describe, expect, it, beforeAll } from 'bun:test'
import {
  generateTranche0AuditSignature,
  generateTrancheNAuditSignature,
  generateAuditSignature,
  verifyTranche0AuditSignature,
  verifyTrancheNAuditSignature,
  verifyAuditSignature,
} from '../utils/audit-signature.ts'
import { type Hex, generateDevAccountValidatorKeyPair } from '../utils/core.ts'
import { DEFAULT_JAM_VERSION, type JamVersion } from '@pbnjam/types'
import type { WorkReport, AuditAnnouncement, IValidatorSetManager, ValidatorKeyTuple } from '@pbnjam/types'
import { generateAnnouncementSignature, verifyAnnouncementSignature } from '../utils/announcement.ts'
import { IETFVRFVerifier } from '@pbnjam/bandersnatch-vrf'
import { IETFVRFVerifierWasm } from '../verifier/ietf-wasm.ts'

const verifier: IETFVRFVerifier | IETFVRFVerifierWasm = new IETFVRFVerifierWasm()

describe('Audit Signature Functions', () => {
  const blockHeaderVrfOutput = new Uint8Array(32).fill(3)
  const trancheNumber = 1n
  
  const [aliceKeyPairError, aliceKeyPair] = generateDevAccountValidatorKeyPair(0, DEFAULT_JAM_VERSION)
  if (aliceKeyPairError) {
    throw new Error(`Failed to generate Alice's key pair: ${aliceKeyPairError.message}`)
  }
  
  const mockWorkReport: WorkReport = {
    packageSpec: {
      hash: '0x1111111111111111111111111111111111111111111111111111111111111111',
      length: 1000n,
      erasureRoot: '0x2222222222222222222222222222222222222222222222222222222222222222',
      exportsRoot: '0x3333333333333333333333333333333333333333333333333333333333333333',
      exportsCount: 5n,
    },
    context: {
      anchor: '0x4444444444444444444444444444444444444444444444444444444444444444',
      stateRoot: '0x5555555555555555555555555555555555555555555555555555555555555555',
      beefyRoot: '0x6666666666666666666666666666666666666666666666666666666666666666',
      lookupAnchor: '0x7777777777777777777777777777777777777777777777777777777777777777',
      lookupAnchorSlot: 1000000n,
      prerequisites: [],
    },
    coreIndex: 0,
    authorizer_hash: '0x8888888888888888888888888888888888888888888888888888888888888888',
    authGasUsed: 5000n,
    authOutput: '0x9999999999999999999999999999999999999999999999999999999999999999',
    segmentRootLookup: [],
    results: [],
  }

  const [bobKeyPairError, bobKeyPair] = generateDevAccountValidatorKeyPair(1, DEFAULT_JAM_VERSION)
  if (bobKeyPairError) {
    throw new Error(`Failed to generate Bob's key pair: ${bobKeyPairError.message}`)
  }

  describe('Input Validation', () => {
    it('rejects secret key that is not 32 bytes (tranche 0)', () => {
      const [error] = generateTranche0AuditSignature(
        new Uint8Array(16),
        blockHeaderVrfOutput,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('32 bytes')
    })

    it('rejects blockHeaderVrfOutput that is not 32 bytes (tranche 0)', () => {
      const [error] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        new Uint8Array(64),
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('32 bytes')
    })

    it('rejects secret key that is not 32 bytes (tranche N)', () => {
      const [error] = generateTrancheNAuditSignature(
        new Uint8Array(16),
        blockHeaderVrfOutput,
        mockWorkReport,
        trancheNumber,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('32 bytes')
    })

    it('rejects blockHeaderVrfOutput that is not 32 bytes (tranche N)', () => {
      const [error] = generateTrancheNAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        new Uint8Array(10),
        mockWorkReport,
        trancheNumber,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('32 bytes')
    })

    it('rejects public key that is not 32 bytes (verify tranche 0)', () => {
      const [error] = verifyTranche0AuditSignature(
        new Uint8Array(64),
        new Uint8Array(96),
        blockHeaderVrfOutput,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('32 bytes')
    })

    it('rejects signature that is not 96 bytes (verify tranche 0)', () => {
      const [error] = verifyTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        new Uint8Array(64),
        blockHeaderVrfOutput,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('96 bytes')
    })
  })

  describe('Determinism', () => {
    it('produces identical outputs for the same inputs (tranche 0)', () => {
      const [, r1] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        DEFAULT_JAM_VERSION,
      )
      const [, r2] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        DEFAULT_JAM_VERSION,
      )
      expect(r1!.signature).toEqual(r2!.signature)
      expect(r1!.banderoutResult).toEqual(r2!.banderoutResult)
    })

    it('produces different outputs for different VRF inputs', () => {
      const [, r1] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        new Uint8Array(32).fill(0x01),
        DEFAULT_JAM_VERSION,
      )
      const [, r2] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        new Uint8Array(32).fill(0x02),
        DEFAULT_JAM_VERSION,
      )
      expect(r1!.banderoutResult).not.toEqual(r2!.banderoutResult)
    })
  })

  describe('Tamper Detection', () => {
    it('rejects tranche 0 signature verified with wrong public key', () => {
      const [, genResult] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        DEFAULT_JAM_VERSION,
      )
      const [error, isValid] = verifyTranche0AuditSignature(
        bobKeyPair.bandersnatchKeyPair.publicKey,
        genResult!.signature,
        blockHeaderVrfOutput,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeUndefined()
      expect(isValid).toBe(false)
    })

    it('rejects tranche 0 signature verified with wrong VRF output', () => {
      const [, genResult] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        DEFAULT_JAM_VERSION,
      )
      const [error, isValid] = verifyTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        genResult!.signature,
        new Uint8Array(32).fill(0xff),
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeUndefined()
      expect(isValid).toBe(false)
    })

    it('rejects tranche N signature verified with wrong tranche number', () => {
      const [, genResult] = generateTrancheNAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        mockWorkReport,
        1,
        DEFAULT_JAM_VERSION,
      )
      const [error, isValid] = verifyTrancheNAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        genResult!.signature,
        blockHeaderVrfOutput,
        mockWorkReport,
        999n,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeUndefined()
      expect(isValid).toBe(false)
    })
  })

  describe('Convenience Functions', () => {
    it('generateAuditSignature routes to tranche 0 when trancheNumber is 0', () => {
      const [directError, directResult] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        DEFAULT_JAM_VERSION,
      )
      const [convError, convResult] = generateAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        0,
        DEFAULT_JAM_VERSION,
      )
      expect(directError).toBeUndefined()
      expect(convError).toBeUndefined()
      expect(directResult!.signature).toEqual(convResult!.signature)
      expect(directResult!.banderoutResult).toEqual(convResult!.banderoutResult)
    })

    it('generateAuditSignature routes to tranche N when trancheNumber > 0', () => {
      const [directError, directResult] = generateTrancheNAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        mockWorkReport,
        3n,
        DEFAULT_JAM_VERSION,
      )
      const [convError, convResult] = generateAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        3n,
        DEFAULT_JAM_VERSION,
        mockWorkReport,
      )
      expect(directError).toBeUndefined()
      expect(convError).toBeUndefined()
      expect(directResult!.signature).toEqual(convResult!.signature)
    })

    it('generateAuditSignature returns error when tranche N without work report', () => {
      const [error] = generateAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        5n,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('Work report is required')
    })

    it('verifyAuditSignature round-trips for tranche 0', () => {
      const [, genResult] = generateAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        0,
        DEFAULT_JAM_VERSION,
      )
      const [error, isValid] = verifyAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        genResult!.signature,
        blockHeaderVrfOutput,
        0,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(error).toBeUndefined()
      expect(isValid).toBe(true)
    })

    it('verifyAuditSignature round-trips for tranche N', () => {
      const [, genResult] = generateAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        2n,
        DEFAULT_JAM_VERSION,
        mockWorkReport,
      )
      const [error, isValid] = verifyAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        genResult!.signature,
        blockHeaderVrfOutput,
        2n,
        verifier,
        DEFAULT_JAM_VERSION,
        mockWorkReport,
      )
      expect(error).toBeUndefined()
      expect(isValid).toBe(true)
    })

    it('verifyAuditSignature returns error when tranche N without work report', () => {
      const [error] = verifyAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        new Uint8Array(96),
        blockHeaderVrfOutput,
        5n,
        verifier,
      )
      expect(error).toBeDefined()
      expect(error!.message).toContain('Work report is required')
    })
  })

  describe('Round Trip Tests', () => {
    it('should complete round trip for generateAnnouncementSignature and verifyAnnouncementSignature', () => {
      const testWorkReports = [
        {
          coreIndex: 0,
          workReportHash: '0x1111111111111111111111111111111111111111111111111111111111111111' as const,
        },
        {
          coreIndex: 1,
          workReportHash: '0x2222222222222222222222222222222222222222222222222222222222222222' as const,
        },
        {
          coreIndex: 2,
          workReportHash: '0x3333333333333333333333333333333333333333333333333333333333333333' as const,
        },
      ]

      const testTranche = 2n
      const testHeaderHash = '0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'

      const [genError, signature] = generateAnnouncementSignature(
        aliceKeyPair.ed25519KeyPair.privateKey,
        testWorkReports,
        testTranche,
        testHeaderHash,
      )

      expect(genError).toBeUndefined()
      expect(signature).toBeDefined()
      expect(typeof signature).toBe('string')
      expect(signature!.startsWith('0x')).toBe(true)
      expect(signature!.length).toBe(130)

      const announcement: AuditAnnouncement = {
        headerHash: testHeaderHash,
        tranche: testTranche,
        announcement: {
          workReports: testWorkReports,
          signature: signature!,
        },
        evidence: new Uint8Array(96).fill(1),
      }

      const [verifyError, isValid] = verifyAnnouncementSignature(
        announcement,
        aliceKeyPair.ed25519KeyPair.publicKey,
      )

      expect(verifyError).toBeUndefined()
      expect(isValid).toBe(true)

      const tamperedAnnouncement: AuditAnnouncement = {
        ...announcement,
        announcement: {
          ...announcement.announcement,
          signature: '0x' + 'f'.repeat(128) as Hex,
        },
      }

      const [tamperError, tamperValid] = verifyAnnouncementSignature(
        tamperedAnnouncement,
        aliceKeyPair.ed25519KeyPair.publicKey,
      )

      expect(tamperError).toBeUndefined()
      expect(tamperValid).toBe(false)

      const tamperedMessageAnnouncement: AuditAnnouncement = {
        ...announcement,
        tranche: 999n,
      }

      const [messageError, messageValid] = verifyAnnouncementSignature(
        tamperedMessageAnnouncement,
        aliceKeyPair.ed25519KeyPair.publicKey,
      )

      expect(messageError).toBeUndefined()
      expect(messageValid).toBe(false)
    })

    it('should complete round trip for audit signature generation and verification', () => {
      const [gen0Error, gen0Result] = generateTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        DEFAULT_JAM_VERSION,
      )
      expect(gen0Error).toBeUndefined()
      expect(gen0Result).toBeDefined()

      const [verify0Error, verify0Valid] = verifyTranche0AuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        gen0Result!.signature,
        blockHeaderVrfOutput,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(verify0Error).toBeUndefined()
      expect(verify0Valid).toBe(true)

      const [genNError, genNResult] = generateTrancheNAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.privateKey,
        blockHeaderVrfOutput,
        mockWorkReport,
        trancheNumber,
        DEFAULT_JAM_VERSION,
      )
      expect(genNError).toBeUndefined()
      expect(genNResult).toBeDefined()

      const [verifyNError, verifyNValid] = verifyTrancheNAuditSignature(
        aliceKeyPair.bandersnatchKeyPair.publicKey,
        genNResult!.signature,
        blockHeaderVrfOutput,
        mockWorkReport,
        trancheNumber,
        verifier,
        DEFAULT_JAM_VERSION,
      )
      expect(verifyNError).toBeUndefined()
      expect(verifyNValid).toBe(true)
    })

  })

    it('should round trip audit signatures under 0.8.1', () => {
      const jamV081: JamVersion = { major: 0, minor: 8, patch: 1 }
      const [keyError, keyPair] = generateDevAccountValidatorKeyPair(4, jamV081)
      expect(keyError).toBeUndefined()

      const output = new Uint8Array(32).fill(7)

      const [gen0Error, gen0Result] = generateTranche0AuditSignature(
        keyPair!.bandersnatchKeyPair.privateKey,
        output,
        jamV081,
      )
      expect(gen0Error).toBeUndefined()
      expect(gen0Result!.signature.length).toBe(96)

      const [verify0Error, verify0Valid] = verifyTranche0AuditSignature(
        keyPair!.bandersnatchKeyPair.publicKey,
        gen0Result!.signature,
        output,
        verifier,
        jamV081,
      )
      expect(verify0Error).toBeUndefined()
      expect(verify0Valid).toBe(true)

      const [genNError, genNResult] = generateTrancheNAuditSignature(
        keyPair!.bandersnatchKeyPair.privateKey,
        output,
        mockWorkReport,
        trancheNumber,
        jamV081,
      )
      expect(genNError).toBeUndefined()

      const [verifyNError, verifyNValid] = verifyTrancheNAuditSignature(
        keyPair!.bandersnatchKeyPair.publicKey,
        genNResult!.signature,
        output,
        mockWorkReport,
        trancheNumber,
        verifier,
        jamV081,
      )
      expect(verifyNError).toBeUndefined()
      expect(verifyNValid).toBe(true)
    })

})
