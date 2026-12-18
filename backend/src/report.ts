import { X509Certificate } from 'crypto';
import { checkAvbTestKeys } from './avbTestKeys';
import { describeProvenance, spkiSha256, type ChainInfo } from './chainInfo';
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
 * The consistency warnings of {@link collectConsistencyWarnings} are added to the reports too.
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

/** The first attestation version of KeyMint: the Remote Key Provisioning HAL requires KeyMint. */
const FIRST_KEYMINT_ATTESTATION_VERSION = 100;

const BOOT_STATE_COLORS: Record<number, string> = {
  [VerifiedBootState.verified]: 'green',
  [VerifiedBootState.selfSigned]: 'yellow',
  [VerifiedBootState.unverified]: 'orange',
  [VerifiedBootState.failed]: 'red',
};

/**
 * Collects the warnings about inconsistencies between the attestation records and the provenance of the
 * chain, typical of an attestation forged in software with a key issued by the Remote Key Provisioning
 * (RKP) servers to another device. They don't affect the result of the test app: they are collected to
 * assess them before turning them into checks, so that stock builds not yet approved by the RKP servers
 * are not rejected.
 * - a Keymaster record (attestation version below 100) in a chain issued by RKP, which requires KeyMint:
 *   the record was not produced by the TEE which holds the RKP key;
 * - a verified boot state different from the one recorded by the RKP servers when the key was provisioned
 *   (field 8 of the provisioning information, e.g. `orange` for an unlocked bootloader);
 * - a verified (green) state with a build not approved by the RKP servers: it is not a certified stock
 *   build, so it is either a custom OS whose key belongs in an m2m allowlist, or a forged attestation.
 * @param records - The attestation records of the attested key and of the app attest key, if any.
 * @param chain - The provenance of the chain, see {@link describeProvenance}.
 * @returns the warnings, empty if there are none.
 */
export const collectConsistencyWarnings = (
  records: AttestationRecord[],
  chain: ChainInfo
): string[] => {
  const warnings: string[] = [];
  const [leaf] = records;
  if (chain.rootType !== 'rkp' || !leaf) {
    return warnings;
  }
  const keymaster = records.find((r) => r.attestationVersion < FIRST_KEYMINT_ATTESTATION_VERSION);
  if (keymaster) {
    warnings.push(
      `Keymaster attestation record (attestation version ${keymaster.attestationVersion}) in a chain issued by the Remote Key Provisioning servers, which require KeyMint: the record was not produced by the TEE which holds the RKP key`
    );
  }
  const attestedState = leaf.rootOfTrust && BOOT_STATE_COLORS[leaf.rootOfTrust.verifiedBootState];
  const provisionedState = chain.provisioningInfo?.provisionedVerifiedBootState;
  if (
    typeof provisionedState === 'string' &&
    attestedState &&
    provisionedState.toLowerCase() !== attestedState
  ) {
    warnings.push(
      `Verified boot state ${attestedState} (bootloader ${leaf.rootOfTrust?.deviceLocked ? 'locked' : 'unlocked'}), but the RKP servers recorded ${provisionedState} when the key was provisioned`
    );
  }
  const buildStatus = chain.provisioningInfo?.build?.status;
  if (
    leaf.rootOfTrust?.verifiedBootState === VerifiedBootState.verified &&
    typeof buildStatus === 'string' &&
    buildStatus !== 'APPROVED'
  ) {
    warnings.push(
      `Verified (green) state with a build ${buildStatus} by the RKP servers: not a certified stock build, so either a custom OS whose verified boot key belongs in an m2m allowlist (${leaf.rootOfTrust.verifiedBootKey}) or a forged attestation`
    );
  }
  return warnings;
};

const isValidAt = (certificate: X509Certificate, now: Date) =>
  new Date(certificate.validFrom) <= now && now <= new Date(certificate.validTo);

const formatValidity = (certificate: X509Certificate) =>
  `${new Date(certificate.validFrom).toISOString()} - ${new Date(certificate.validTo).toISOString()}`;

/**
 * Collects the warnings about the validity of the leaf and of the root certificate. They don't affect
 * the result, as in io-wallet: the root is trusted by its public key (e.g. the old Google RSA root
 * certificate, expired on 2026-05-24, has the same key of the current ones) and the dates of the leaf
 * come from the device clock or are fixed by KeyMint. The intermediate certificates are enforced.
 * @param x509Chain - The certificate chain.
 * @param now - The verification time.
 * @returns the warnings, empty if there are none.
 */
export const collectValidityWarnings = (x509Chain: X509Certificate[], now: Date): string[] => {
  const warnings: string[] = [];
  const leaf = x509Chain[0];
  const root = x509Chain.length > 1 ? x509Chain[x509Chain.length - 1] : undefined;
  if (leaf && !isValidAt(leaf, now)) {
    warnings.push(
      `Attested key certificate not valid at the verification time (${formatValidity(leaf)}): accepted, as by io-wallet, since its dates come from the device`
    );
  }
  if (root && !isValidAt(root, now)) {
    warnings.push(
      `Root certificate not valid at the verification time (${formatValidity(root)}): accepted, as by io-wallet, since the root is trusted by its public key`
    );
  }
  return warnings;
};

/**
 * Describes a certificate chain and its attestation records for the test reports. It never throws, so
 * that the report is available also when the verification fails. The provenance of the chain
 * (`rkp` or `factory` root type, batch CA, RKP provisioning information) is described by {@link describeProvenance}.
 * @param x509Chain - The certificate chain.
 * @param now - The verification time, for the validity warnings.
 * @returns the description of the chain.
 */
export const describeChain = (x509Chain: X509Certificate[], now = new Date()) => {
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
    const chain = describeProvenance(
      x509Chain,
      attestKey ? 2 : 1,
      leaf.record.rootOfTrust?.verifiedBootHash
    );
    const records = attestKey ? [leaf.record, attestKey.record] : [leaf.record];
    return {
      certificates,
      attestedKey: describeRecord(leaf.record),
      attestKey: attestKey ? describeRecord(attestKey.record) : undefined,
      chain,
      warnings: [
        ...collectValidityWarnings(x509Chain, now),
        ...collectWarnings(leaf.record),
        ...collectConsistencyWarnings(records, chain),
      ],
    };
  } catch (e) {
    return {
      certificates,
      parseError: e instanceof Error ? e.message : `${e}`,
      warnings: collectValidityWarnings(x509Chain, now),
    };
  }
};
