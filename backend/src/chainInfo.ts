import { createHash, createPublicKey, X509Certificate } from 'crypto';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { GOOGLE_ROOT_PUBLIC_KEYS_PEM } from './googleRoots';

/**
 * OID of the provisioning information extension, added by the Google Remote Key Provisioning (RKP)
 * servers to the certificate they issue to the device (subject "O=TEE" or "O=StrongBox").
 * {@link https://developer.android.com/privacy-and-security/security-key-attestation}
 */
export const PROVISIONING_INFO_OID = '1.3.6.1.4.1.11129.2.1.30';

/** Names of the Google Hardware Attestation Root CAs, in the order of {@link GOOGLE_ROOT_PUBLIC_KEYS_PEM}. */
const GOOGLE_ROOT_NAMES = ['google-rsa-4096', 'google-ec-p384'];

/** A CBOR value, as decoded by {@link decodeCbor}: byte strings are lowercase hex encoded. */
export type CborValue =
  | number
  | string
  | boolean
  | null
  | undefined
  | CborValue[]
  | { [key: string]: CborValue };

const MAX_CBOR_DEPTH = 8;

/**
 * Decodes the subset of CBOR (RFC 8949) used by the provisioning information extension:
 * integers, byte and text strings, arrays, maps and simple values, with definite lengths only.
 * Map keys are converted to strings. Byte strings are returned as lowercase hex.
 * @param data - The CBOR encoded bytes.
 * @returns the decoded value.
 * @throws {Error} - If the data is malformed, uses unsupported features or has trailing bytes.
 */
export const decodeCbor = (data: Buffer): CborValue => {
  let offset = 0;
  const take = (length: number) => {
    if (offset + length > data.length) {
      throw new Error('Truncated CBOR data');
    }
    const value = data.subarray(offset, offset + length);
    offset += length;
    return value;
  };
  const readArgument = (info: number) => {
    if (info < 24) return info;
    if (info === 24) return take(1).readUInt8(0);
    if (info === 25) return take(2).readUInt16BE(0);
    if (info === 26) return take(4).readUInt32BE(0);
    if (info === 27) {
      const value = take(8).readBigUInt64BE(0);
      if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error('CBOR integer too large');
      }
      return Number(value);
    }
    throw new Error('Unsupported CBOR length');
  };
  const read = (depth: number): CborValue => {
    if (depth > MAX_CBOR_DEPTH) {
      throw new Error('CBOR data nested too deeply');
    }
    const initial = take(1).readUInt8(0);
    const major = initial >> 5;
    const info = initial & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      if (info === 23) return undefined;
      throw new Error('Unsupported CBOR simple value');
    }
    const argument = readArgument(info);
    switch (major) {
      case 0:
        return argument;
      case 1:
        return -1 - argument;
      case 2:
        return take(argument).toString('hex');
      case 3:
        return take(argument).toString('utf-8');
      case 4:
        return Array.from({ length: argument }, () => read(depth + 1));
      case 5: {
        const map: { [key: string]: CborValue } = {};
        for (let i = 0; i < argument; i++) {
          const key = read(depth + 1);
          if (typeof key !== 'number' && typeof key !== 'string') {
            throw new Error('Unsupported CBOR map key');
          }
          map[String(key)] = read(depth + 1);
        }
        return map;
      }
      default:
        throw new Error('Unsupported CBOR tag');
    }
  };
  const value = read(0);
  if (offset !== data.length) {
    throw new Error('Trailing bytes after the CBOR data');
  }
  return value;
};

/**
 * The provisioning information extension, with readable names for the known fields.
 * The extension is a CBOR map: the field 1 is the number of certificates issued and the field 3 the
 * manufacturer; the names of the fields of the map 5 are inferred from real chains (stock OS: `APPROVED`,
 * with the verified boot hash and the build fingerprint; GrapheneOS and /e/OS: `NOT_APPROVED`, without them).
 */
export type ProvisioningInfo = {
  /** Field 1: approximate number of certificates issued to the device by the RKP servers. */
  certsIssued?: number;
  /** Field 3: the manufacturer of the device, as registered with the RKP servers. */
  manufacturer?: string;
  /** Field 5: the evaluation of the running build by the RKP servers. */
  build?: {
    /** Field 5.1: `APPROVED` or `NOT_APPROVED`. */
    status?: CborValue;
    /** Field 5.2: the verified boot hash (vbmeta digest) of the approved build. */
    verifiedBootHash?: CborValue;
    /** Field 5.3: a second approval status, `APPROVED` along with 5.1 in the samples. */
    status3?: CborValue;
    /** Field 5.4: the fingerprint of the approved build. */
    fingerprint?: CborValue;
    /** Field 5.6: the form factor of the device, e.g. `PHONE`. */
    formFactor?: CborValue;
  };
  /**
   * Field 7: a patch level (YYYYMMDD) recorded by the RKP servers when the key was provisioned.
   * Inferred from a single chain, where it differs from the attested patch levels.
   */
  provisionedPatchLevel?: CborValue;
  /**
   * Field 8: the verified boot state (`green`, `yellow`, `orange`) recorded by the RKP servers when the key
   * was provisioned. Inferred from a single chain (`orange`), see {@link describeProvenance}.
   */
  provisionedVerifiedBootState?: CborValue;
  /** The whole decoded map, so that unknown fields are not lost. */
  raw: CborValue;
};

const asMap = (value: CborValue) =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value : undefined;

/**
 * Parses the value of the provisioning information extension.
 * @param value - The CBOR encoded extension value.
 * @returns the {@link ProvisioningInfo}.
 * @throws {Error} - If the value is not a CBOR map.
 */
export const parseProvisioningInfo = (value: Buffer): ProvisioningInfo => {
  const raw = decodeCbor(value);
  const map = asMap(raw);
  if (!map) {
    throw new Error('The provisioning information is not a CBOR map');
  }
  const build = asMap(map['5']);
  return {
    certsIssued: typeof map['1'] === 'number' ? map['1'] : undefined,
    manufacturer: typeof map['3'] === 'string' ? map['3'] : undefined,
    build: build && {
      status: build['1'],
      verifiedBootHash: build['2'],
      status3: build['3'],
      fingerprint: build['4'],
      formFactor: build['6'],
    },
    provisionedPatchLevel: map['7'],
    provisionedVerifiedBootState: map['8'],
    raw,
  };
};

/**
 * Extracts the raw value of an extension from a certificate.
 * @param certificate - The {@link X509Certificate} to inspect.
 * @param oid - The OID of the extension.
 * @returns the extension value or undefined if the extension is not present.
 */
const extractExtensionValue = (certificate: X509Certificate, oid: string) => {
  const asn1 = asn1js.fromBER(certificate.raw);
  const parsed = new pkijs.Certificate({ schema: asn1.result });
  const value = parsed.extensions?.find((e) => e.extnID === oid)?.extnValue.getValue();
  return value && Buffer.from(value);
};

/**
 * The SHA-256 digest of the DER encoded SubjectPublicKeyInfo of a certificate, lowercase hex.
 * @param certificate - The certificate.
 * @returns the digest.
 */
export const spkiSha256 = (certificate: X509Certificate) =>
  createHash('sha256')
    .update(certificate.publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');

/**
 * Identifies the Google Hardware Attestation Root CA whose key signs the last certificate of a chain:
 * the self-signed root itself or, when the chain is sent without it, the certificate it issued.
 * @param root - The last certificate of the chain.
 * @returns the name of the root, or undefined if it is not a Google root (e.g. the roots of the tests).
 */
const identifyRoot = (root: X509Certificate) => {
  const index = GOOGLE_ROOT_PUBLIC_KEYS_PEM.findIndex((pem) => {
    try {
      return root.verify(createPublicKey(pem));
    } catch {
      return false;
    }
  });
  return index === -1 ? undefined : GOOGLE_ROOT_NAMES[index];
};

const RKP_CA_SUBJECT = /(^|\n|, )O=Google LLC(\n|, )CN=Droid CA\d+$/;

/**
 * The provenance of an attestation chain, for the test reports and for the per-device lists
 * of the custom OSes (e.g. the expected root type and the batch CA of a factory provisioned device).
 */
export type ChainInfo = {
  /**
   * `rkp` when the attestation key has been issued by the Google Remote Key Provisioning servers,
   * `factory` when it has been injected in the factory (keybox) and is signed by the manufacturer's intermediates.
   */
  rootType: 'rkp' | 'factory';
  /** The Google root which signs the chain, undefined if it is not a Google root. */
  rootKey?: string;
  /** The index in the chain of the first certificate above the attestation records. */
  intermediateCaIndex?: number;
  /**
   * The SHA-256 of the SubjectPublicKeyInfo of that certificate: with a factory provisioned key it is the
   * batch certificate, shared by a model or a production batch; with RKP it is specific to the device and
   * rotates with the short-lived certificates, so it does not identify the model.
   */
  intermediateCaSpkiSha256?: string;
  /** The provisioning information extension of the RKP certificate, if any. */
  provisioningInfo?: ProvisioningInfo;
  /** Whether the verified boot hash approved by the RKP servers is the one attested by the leaf. */
  provisioningInfoBootHashMatches?: boolean;
  /** Errors found while reading the provisioning information, which never make the report fail. */
  provisioningInfoError?: string;
};

/**
 * Describes the provenance of an attestation chain. It never throws.
 * @param x509Chain - The chain, from the attested key to the root.
 * @param recordsCount - The number of certificates with an attestation record (1 or 2, with an app attest key).
 * @param attestedBootHash - The verified boot hash attested by the leaf, if any.
 * @returns the {@link ChainInfo}.
 */
export const describeProvenance = (
  x509Chain: X509Certificate[],
  recordsCount: number,
  attestedBootHash?: string
): ChainInfo => {
  let provisioningInfo: ProvisioningInfo | undefined;
  let provisioningInfoError: string | undefined;
  for (const certificate of x509Chain) {
    try {
      const value = extractExtensionValue(certificate, PROVISIONING_INFO_OID);
      if (value) {
        provisioningInfo = parseProvisioningInfo(value);
        break;
      }
    } catch (e) {
      provisioningInfoError = e instanceof Error ? e.message : `${e}`;
    }
  }
  const rkp =
    provisioningInfo !== undefined ||
    x509Chain.some((c) => RKP_CA_SUBJECT.test(c.subject));
  const intermediate = x509Chain[recordsCount];
  const approvedHash = provisioningInfo?.build?.verifiedBootHash;
  const root = x509Chain[x509Chain.length - 1];
  return {
    rootType: rkp ? 'rkp' : 'factory',
    rootKey: root && identifyRoot(root),
    intermediateCaIndex: intermediate ? recordsCount : undefined,
    intermediateCaSpkiSha256: intermediate && spkiSha256(intermediate),
    provisioningInfo,
    provisioningInfoBootHashMatches:
      typeof approvedHash === 'string' && attestedBootHash !== undefined
        ? approvedHash.toLowerCase() === attestedBootHash.toLowerCase()
        : undefined,
    provisioningInfoError,
  };
};
