import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'fs';
import * as path from 'path';
import { X509Certificate } from 'crypto';
import { IODEOS_ALLOWLIST_SNAPSHOT } from '../src/iodeosAllowlist';
import { collectValidityWarnings, describeChain } from '../src/report';
import { getGoogleRootPublicKeys } from '../src/verification';
import { FIXTURES_DIR, readPemChainFixture, verifyEncoded as verifyAttestation } from './helpers';

// Pixel 6 running iodéOS: StrongBox, factory provisioned key, old Google RSA root certificate
// (serial e8fa196314d2fa18, expired on 2026-05-24, same key of the current RSA root certificates)
const PIXEL6 = 'google-oriole-iodeos-sb-factory-expired-root.pem';
const PIXEL6_CHALLENGE = '1797580861.VwFSDuADMeheCzafDrJlgw.SvFNC74oi-8PaQIWA4sP_g';
const PIXEL6_DATE = new Date('2026-12-18T07:56:03.845Z');

const readChain = (name: string) =>
  (
    fs
      .readFileSync(path.join(FIXTURES_DIR, name), 'utf-8')
      .match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []
  ).map((pem) => new X509Certificate(pem));

const options = (overrides: Record<string, unknown> = {}) => ({
  challenge: PIXEL6_CHALLENGE,
  packageNames: ['it.capptests.itwattauditor'],
  signatureDigests: ['477cf555b636125b7bdaf126b694f3b990fdc4f8ae5247fdd29296becd160053'],
  trustedSelfSignedBootKeys: new Set<string>(),
  iodeOsBootKeys: new Set(IODEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys),
  rootPublicKeys: getGoogleRootPublicKeys(),
  getCrl: async () => ({ entries: {} }),
  now: PIXEL6_DATE,
  ...overrides,
});

describe('validity of the leaf and of the root certificate', () => {
  it('accepts a real chain with the expired Google RSA root certificate (Pixel 6, iodéOS)', async () => {
    const result = await verifyAttestation(readPemChainFixture(PIXEL6), options());
    assert.equal(result.os, 'iodeos');
    assert.ok(result.attestKeyPublicKey);
  });

  it('reports the expired root certificate as a warning', () => {
    const report = describeChain(readChain(PIXEL6), PIXEL6_DATE);
    assert.ok('chain' in report);
    assert.equal(report.chain?.rootType, 'factory');
    assert.equal(report.chain?.rootKey, 'google-rsa-4096');
    assert.deepEqual(report.warnings, [
      'Root certificate not valid at the verification time (2016-05-26T16:28:52.000Z - 2026-05-24T16:28:52.000Z): accepted, as by io-wallet, since the root is trusted by its public key',
    ]);
  });

  it('reports a leaf which is not yet valid as a warning', () => {
    // Leaf of a Pixel 4a (Keymaster 4), whose validity starts at the device time of the key generation
    const [leaf] = readChain('google-sunfish-leaf-device-clock.pem');
    const root = readChain('motorola-g71-tee-rsa-factory.pem').at(-1)!;
    const now = new Date(new Date(leaf!.validFrom).getTime() - 60_000);
    const warnings = collectValidityWarnings([leaf!, root], now);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0] ?? '', /^Attested key certificate not valid at the verification time/);
  });

  it('reports nothing for a chain with valid leaf and root certificates', () => {
    assert.deepEqual(
      collectValidityWarnings(readChain('motorola-g71-tee-rsa-factory.pem'), new Date('2026-11-19T23:31:30Z')),
      []
    );
  });

  it('still rejects expired intermediate certificates', async () => {
    await assert.rejects(
      verifyAttestation(readPemChainFixture(PIXEL6), options({ now: new Date('2031-01-01T00:00:00Z') })),
      /Intermediate certificates expired or not yet valid/
    );
  });
});
