import * as crypto from 'crypto';
import { GrapheneOsAllowlist } from './grapheneosAllowlist';
import { IodeOsAllowlist } from './iodeosAllowlist';

/**
 * Configuration read from the environment variables, see the README.
 */
export type Config = {
  /** Secret used to sign the challenges and the registration tokens (HMAC-SHA256). */
  secret: Buffer;
  /** Allowed package names of the app. */
  packageNames: string[];
  /** Allowed SHA-256 digests (hex) of the app signing certificates. */
  signatureDigests: string[];
  /** Validity of the challenges in seconds. */
  challengeTtlSeconds: number;
  /** Additional verified boot keys (hex) of self-signed OSes trusted by the operator, see the README. */
  extraTrustedBootKeys?: string[];
  /** Values of EXTRA_TRUSTED_BOOT_KEYS ignored because they are not SHA-256 fingerprints. */
  ignoredExtraTrustedBootKeys?: string[];
};

export const DEFAULT_PACKAGE_NAME = 'it.capptests.itwattauditor';

let devSecret: Buffer | undefined;

const list = (value: string | undefined) =>
  (value ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

const VERIFIED_BOOT_KEY = /^[0-9a-f]{64}$/;

const warnedBootKeys = new Set<string>();

/**
 * Parses the additional verified boot keys: SHA-256 fingerprints (hex), comma separated, with or
 * without colons. A value which is not a SHA-256 fingerprint is ignored, logged once and reported by
 * /api/status, so that it doesn't affect the other keys and the other verifications.
 * @param value - The value of EXTRA_TRUSTED_BOOT_KEYS.
 * @returns the lowercase keys and the ignored values.
 */
const parseBootKeys = (value: string | undefined) => {
  const keys: string[] = [];
  const ignored: string[] = [];
  for (const key of list(value)) {
    const normalized = key.replace(/:/g, '').toLowerCase();
    if (VERIFIED_BOOT_KEY.test(normalized)) {
      keys.push(normalized);
    } else {
      ignored.push(key);
      if (!warnedBootKeys.has(key)) {
        warnedBootKeys.add(key);
        console.warn(`EXTRA_TRUSTED_BOOT_KEYS: ignored invalid SHA-256 fingerprint: ${key}`);
      }
    }
  }
  return { keys, ignored };
};

/**
 * Reads the configuration. SERVER_SECRET is required on Vercel: without it each serverless instance
 * would sign with a different secret. Locally a random secret is generated for the process.
 * @param env - The environment variables.
 * @returns the {@link Config}.
 * @throws {Error} - If SERVER_SECRET is missing on Vercel or too short.
 */
export const getConfig = (env: NodeJS.ProcessEnv = process.env): Config => {
  let secret: Buffer;
  if (env.SERVER_SECRET) {
    secret = Buffer.from(env.SERVER_SECRET, 'utf-8');
    if (secret.length < 32) {
      throw new Error('SERVER_SECRET must be at least 32 characters long');
    }
  } else if (env.VERCEL) {
    throw new Error('SERVER_SECRET must be set in the Vercel project settings');
  } else {
    devSecret ??= crypto.randomBytes(32);
    secret = devSecret;
  }
  const extraBootKeys = parseBootKeys(env.EXTRA_TRUSTED_BOOT_KEYS);
  return {
    secret,
    packageNames: list(env.ANDROID_PACKAGE_NAMES).length
      ? list(env.ANDROID_PACKAGE_NAMES)
      : [DEFAULT_PACKAGE_NAME],
    // Digests may be copied from apksigner or keytool, with colons and uppercase
    signatureDigests: list(env.ANDROID_SIGNATURE_DIGESTS).map((digest) =>
      digest.replace(/:/g, '').toLowerCase()
    ),
    challengeTtlSeconds: Number(env.CHALLENGE_TTL_SECONDS) || 300,
    extraTrustedBootKeys: extraBootKeys.keys,
    ignoredExtraTrustedBootKeys: extraBootKeys.ignored,
  };
};

let grapheneOsAllowlist: GrapheneOsAllowlist | undefined;

/**
 * Gets the GrapheneOS allowlist of the serverless instance, refreshed at most every 24 hours.
 * GRAPHENEOS_ALLOWED_SIGNERS optionally overrides the pinned GrapheneOS allowed_signers.
 * @returns the {@link GrapheneOsAllowlist}.
 */
export const getGrapheneOsAllowlist = async () => {
  grapheneOsAllowlist ??= new GrapheneOsAllowlist({
    allowedSigners: process.env.GRAPHENEOS_ALLOWED_SIGNERS || undefined,
    timeoutMs: 5000,
  });
  await grapheneOsAllowlist.ensureFresh();
  return grapheneOsAllowlist;
};

let iodeOsAllowlist: IodeOsAllowlist | undefined;

/**
 * Gets the iodéOS allowlist of the serverless instance, refreshed at most every 24 hours.
 * IODEOS_MINISIGN_PUBLIC_KEY optionally overrides the pinned iodé minisign public key.
 * @returns the {@link IodeOsAllowlist}.
 */
export const getIodeOsAllowlist = async () => {
  iodeOsAllowlist ??= new IodeOsAllowlist({
    publicKey: process.env.IODEOS_MINISIGN_PUBLIC_KEY || undefined,
    timeoutMs: 5000,
  });
  await iodeOsAllowlist.ensureFresh();
  return iodeOsAllowlist;
};
