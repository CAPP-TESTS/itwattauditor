import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as crypto from 'crypto';
import { VerifiedBootState } from '@peculiar/asn1-android';
import { AOSP_AVB_TEST_KEYS, MANUFACTURER_AVB_TEST_KEYS } from '../src/avbTestKeys';
import { GRAPHENEOS_ALLOWLIST_SNAPSHOT } from '../src/grapheneosAllowlist';
import type { AttestationRecord } from '../src/keyDescription';
import { collectWarnings } from '../src/report';
import { readFixture } from './helpers';

const AOSP_TESTKEY_RSA2048 = '22de3994532196f61c039e90260d78a93a4c57362c7e789be928036e80b77c8c';
const AOSP_TESTKEY_RSA4096 = '7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6';
const ONEPLUS_TESTKEY_RSA4096 = 'cf2f0bc143c118fe0075574ae952bac295b99045c2b2557566f176f48644da5f';
// Verified boot key attested by a Volla device: SHA-256 of the modulus of a MediaTek sample key
const MEDIATEK_SAMPLE_KEY_MODULUS = '952a0d4b2ce11a057b3da1ba63105da1e4b5e52efab0cb16557ed267370e9506';

/**
 * Computes the AVB public key digest of an RSA public key, as avbtool does:
 * SHA-256 of AvbRSAPublicKeyHeader(key_num_bits, n0inv) || n || rr.
 */
const avbPublicKeyDigest = (publicKeyPem: string) => {
  const jwk = crypto.createPublicKey(publicKeyPem).export({ format: 'jwk' });
  const n = BigInt(`0x${Buffer.from(jwk.n as string, 'base64url').toString('hex')}`);
  const bits = n.toString(2).length;
  const b = 2n ** 32n;
  const modInverse = (a: bigint, m: bigint) => {
    let [oldR, r, oldS, s] = [a % m, m, 1n, 0n];
    while (r !== 0n) {
      const q = oldR / r;
      [oldR, r] = [r, oldR - q * r];
      [oldS, s] = [s, oldS - q * s];
    }
    return ((oldS % m) + m) % m;
  };
  const toBytes = (value: bigint) => Buffer.from(value.toString(16).padStart(bits / 4, '0'), 'hex');
  const header = Buffer.alloc(8);
  header.writeUInt32BE(bits, 0);
  header.writeUInt32BE(Number(b - modInverse(n, b)), 4);
  const rr = (2n ** BigInt(bits)) ** 2n % n;
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([header, toBytes(n), toBytes(rr)]))
    .digest('hex');
};

/** SHA-256 of the big-endian modulus of an RSA public key. */
const modulusDigest = (publicKeyPem: string) =>
  crypto
    .createHash('sha256')
    .update(Buffer.from(crypto.createPublicKey(publicKeyPem).export({ format: 'jwk' }).n as string, 'base64url'))
    .digest('hex');

const record = (verifiedBootState: number, verifiedBootKey: string) =>
  ({ rootOfTrust: { deviceLocked: true, verifiedBootState, verifiedBootKey } }) as unknown as AttestationRecord;

describe('AVB test key blocklists', () => {
  it('contains the AVB digests of the AOSP test keys', () => {
    // Public keys of external/avb/test/data/testkey_rsa2048.pem and testkey_rsa4096.pem
    assert.equal(avbPublicKeyDigest(readFixture('aosp-avb-testkey_rsa2048.pub.pem')), AOSP_TESTKEY_RSA2048);
    assert.equal(avbPublicKeyDigest(readFixture('aosp-avb-testkey_rsa4096.pub.pem')), AOSP_TESTKEY_RSA4096);
    assert.equal(AOSP_AVB_TEST_KEYS.get(AOSP_TESTKEY_RSA2048), 'external/avb/test/data/testkey_rsa2048.pem');
    assert.equal(AOSP_AVB_TEST_KEYS.get(AOSP_TESTKEY_RSA4096), 'external/avb/test/data/testkey_rsa4096.pem');
  });

  for (const [fixture, name] of [
    ['mediatek-sample-cert-key1.pub.pem', 'MediaTek SDK sample certificate key 1'],
    ['mediatek-sample-cert-key2.pub.pem', 'MediaTek SDK sample certificate key 2'],
    ['mediatek-lk-key0.pub.pem', 'MediaTek lk default key'],
  ] as const) {
    it(`contains both digests of the MediaTek default key ${fixture}`, () => {
      // Public keys extracted from the lk bootloader of the Volla devices
      const publicKeyPem = readFixture(fixture);
      assert.equal(MANUFACTURER_AVB_TEST_KEYS.get(avbPublicKeyDigest(publicKeyPem)), `${name} (AVB public key)`);
      assert.equal(MANUFACTURER_AVB_TEST_KEYS.get(modulusDigest(publicKeyPem)), `${name} (modulus)`);
    });
  }

  it('contains disjoint lowercase SHA-256 hex digests', () => {
    const aosp = [...AOSP_AVB_TEST_KEYS.keys()];
    const manufacturers = [...MANUFACTURER_AVB_TEST_KEYS.keys()];
    for (const digest of [...aosp, ...manufacturers]) {
      assert.match(digest, /^[0-9a-f]{64}$/);
    }
    assert.deepEqual(aosp.filter((digest) => manufacturers.includes(digest)), []);
  });

  it('does not contain the official GrapheneOS verified boot keys', () => {
    for (const digest of GRAPHENEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys) {
      assert.equal(AOSP_AVB_TEST_KEYS.has(digest), false);
      assert.equal(MANUFACTURER_AVB_TEST_KEYS.has(digest), false);
    }
  });
});

describe('collectWarnings', () => {
  it('warns about a verified OS signed with an AOSP test key', () => {
    assert.deepEqual(collectWarnings(record(VerifiedBootState.verified, AOSP_TESTKEY_RSA4096)), [
      `VerifiedBootKey of the verified OS is a public AOSP test key (external/avb/test/data/testkey_rsa4096.pem): ${AOSP_TESTKEY_RSA4096}`,
    ]);
  });

  it('warns about a self-signed OS signed with a manufacturer test key, case insensitive', () => {
    assert.deepEqual(
      collectWarnings(record(VerifiedBootState.selfSigned, ONEPLUS_TESTKEY_RSA4096.toUpperCase())),
      [
        `VerifiedBootKey of the self-signed OS is a public manufacturer test key (OnePlus testkey_rsa4096_oneplus.pem): ${ONEPLUS_TESTKEY_RSA4096}`,
      ]
    );
  });

  it('warns about the MediaTek sample key attested by a Volla device', () => {
    assert.deepEqual(collectWarnings(record(VerifiedBootState.verified, MEDIATEK_SAMPLE_KEY_MODULUS)), [
      `VerifiedBootKey of the verified OS is a public manufacturer test key (MediaTek SDK sample certificate key 2 (modulus)): ${MEDIATEK_SAMPLE_KEY_MODULUS}`,
    ]);
  });

  it('does not warn about other keys or unverified boot states', () => {
    assert.deepEqual(collectWarnings(record(VerifiedBootState.verified, '12'.repeat(32))), []);
    assert.deepEqual(collectWarnings(record(VerifiedBootState.unverified, AOSP_TESTKEY_RSA2048)), []);
    assert.deepEqual(collectWarnings({} as AttestationRecord), []);
  });
});
