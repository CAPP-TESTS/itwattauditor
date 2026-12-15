import { X509Certificate } from 'crypto';
import { checkAvbTestKeys } from './avbTestKeys';
import { describeProvenance, spkiSha256 } from './chainInfo';
import { findAttestationRecords, SecurityLevel, VerifiedBootState, type AttestationRecord } from './keyDescription';

const SECURITY_LEVELS: Record<number, string> = {
  [SecurityLevel.software]: 'Software',
  [SecurityLevel.trustedEnvironment]: 'TrustedEnvironment',
  [SecurityLevel.strongBox]: 'StrongBox',
};

const BOOT_STATES: Record<number, string> = {
  [VerifiedBootState.verified]: 'Verified (green)',
  [VerifiedBootState.selfSigned]: 'SelfSigned (yellow)',
  [VerifiedBootState.unverified]: 'Unverified (orange)',
  [VerifiedBootState.failed]: 'Failed (red)',
};

const PURPOSES: Record<number, string> = {
  0: 'ENCRYPT',
  1: 'DECRYPT',
  2: 'SIGN',
  3: 'VERIFY',
  5: 'WRAP_KEY',
  6: 'AGREE_KEY',
  7: 'ATTEST_KEY',
};

/**
 * Describes an attestation record for the test reports, with readable names.
 */
export const describeRecord = (record: AttestationRecord) => ({
  attestationVersion: record.attestationVersion,
  attestationSecurityLevel: SECURITY_LEVELS[record.attestationSecurityLevel] ?? record.attestationSecurityLevel,
  keymasterVersion: record.keymasterVersion,
  keymasterSecurityLevel: SECURITY_LEVELS[record.keymasterSecurityLevel] ?? record.keymasterSecurityLevel,
  attestationChallenge: record.attestationChallenge.toString('utf-8'),
  purposes: record.purposes?.map((p) => PURPOSES[p] ?? p),
  origin: record.origin === 0 ? 'GENERATED' : record.origin,
  rootOfTrust: record.rootOfTrust && {
    deviceLocked: record.rootOfTrust.deviceLocked,
    verifiedBootState:
      BOOT_STATES[record.rootOfTrust.verifiedBootState] ?? record.rootOfTrust.verifiedBootState,
    verifiedBootKey: record.rootOfTrust.verifiedBootKey,
    verifiedBootHash: record.rootOfTrust.verifiedBootHash,
  },
  osVersion: record.osVersion,
  osPatchLevel: record.osPatchLevel,
  vendorPatchLevel: record.vendorPatchLevel,
  bootPatchLevel: record.bootPatchLevel,
  attestationApplicationId: record.attestationApplicationId,
});

/**
 * Collects the warnings about an attestation record which don't affect the result of the test app, but
 * that the io-wallet Wallet Provider would reject, with the same reason:
 * - the verified boot key of a verified or self-signed OS is a public AVB test key, see {@link checkAvbTestKeys}.
 * @param record - The attestation record of the attested key.
 * @returns the warnings, empty if there are none.
 */
export const collectWarnings = (record: AttestationRecord): string[] => {
  const rootOfTrust = record.rootOfTrust;
  const os =
    rootOfTrust?.verifiedBootState === VerifiedBootState.verified
      ? 'verified'
      : rootOfTrust?.verifiedBootState === VerifiedBootState.selfSigned
        ? 'self-signed'
        : undefined;
  const avbTestKey = rootOfTrust && os && checkAvbTestKeys(os, rootOfTrust.verifiedBootKey);
  return avbTestKey ? [avbTestKey] : [];
};

/**
 * Describes a certificate chain and its attestation records for the test reports. It never throws, so
 * that the report is available also when the verification fails. The provenance of the chain
 * (`rkp` or `factory` root type, batch CA, RKP provisioning information) is described by {@link describeProvenance}.
 * @param x509Chain - The certificate chain.
 * @returns the description of the chain.
 */
export const describeChain = (x509Chain: X509Certificate[]) => {
  const certificates = x509Chain.map((c) => ({
    subject: c.subject,
    issuer: c.issuer,
    serialNumber: c.serialNumber.toLowerCase(),
    validFrom: new Date(c.validFrom).toISOString(),
    validTo: new Date(c.validTo).toISOString(),
    publicKeyType: c.publicKey.asymmetricKeyType,
    spkiSha256: spkiSha256(c),
  }));
  try {
    const { leaf, attestKey } = findAttestationRecords(x509Chain);
    return {
      certificates,
      attestedKey: describeRecord(leaf.record),
      attestKey: attestKey ? describeRecord(attestKey.record) : undefined,
      chain: describeProvenance(
        x509Chain,
        attestKey ? 2 : 1,
        leaf.record.rootOfTrust?.verifiedBootHash
      ),
      warnings: collectWarnings(leaf.record),
    };
  } catch (e) {
    return { certificates, parseError: e instanceof Error ? e.message : `${e}` };
  }
};
