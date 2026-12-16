import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'fs';
import * as path from 'path';
import { X509Certificate } from 'crypto';
import { decodeCbor, describeProvenance, parseProvisioningInfo } from '../src/chainInfo';
import { SecurityLevel, VerifiedBootState } from '@peculiar/asn1-android';
import { collectConsistencyWarnings, describeChain } from '../src/report';
import { FIXTURES_DIR, GRAPHENEOS_BOOT_KEY } from './helpers';

const readChain = (name: string) =>
  (
    fs
      .readFileSync(path.join(FIXTURES_DIR, name), 'utf-8')
      .match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []
  ).map((pem) => new X509Certificate(pem));

const cbor = (hex: string) => decodeCbor(Buffer.from(hex, 'hex'));

describe('decodeCbor', () => {
  it('decodes integers, strings and simple values', () => {
    assert.equal(cbor('17'), 23);
    assert.equal(cbor('1818'), 24);
    assert.equal(cbor('190100'), 256);
    assert.equal(cbor('1a00010000'), 65536);
    assert.equal(cbor('1b0000000100000000'), 4294967296);
    assert.equal(cbor('20'), -1);
    assert.equal(cbor('3863'), -100);
    assert.equal(cbor('43010203'), '010203');
    assert.equal(cbor('6449455446'), 'IETF');
    assert.equal(cbor('f4'), false);
    assert.equal(cbor('f5'), true);
    assert.equal(cbor('f6'), null);
  });

  it('decodes arrays and maps, with string keys', () => {
    assert.deepEqual(cbor('83010203'), [1, 2, 3]);
    assert.deepEqual(cbor('a201020304'), { '1': 2, '3': 4 });
    assert.deepEqual(cbor('a16161a1016162'), { a: { '1': 'b' } });
  });

  it('rejects malformed or unsupported data', () => {
    assert.throws(() => cbor(''), /Truncated/);
    assert.throws(() => cbor('6449'), /Truncated/);
    assert.throws(() => cbor('0101'), /Trailing bytes/);
    assert.throws(() => cbor('9f01ff'), /Unsupported CBOR length/);
    assert.throws(() => cbor('c101'), /Unsupported CBOR tag/);
    assert.throws(() => cbor('1bffffffffffffffff'), /too large/);
    assert.throws(() => cbor('a1800102'), /Unsupported CBOR map key/);
    assert.throws(() => cbor('81'.repeat(10) + '01'), /nested too deeply/);
  });
});

describe('parseProvisioningInfo', () => {
  it('names the known fields and keeps the raw map', () => {
    // {1: 32, 3: "Fairphone", 5: {1: "NOT_APPROVED"}}, as issued to a Fairphone 6 running /e/OS
    const info = parseProvisioningInfo(
      Buffer.from('a301182003694661697270686f6e6505a1016c4e4f545f415050524f564544', 'hex')
    );
    assert.equal(info.certsIssued, 32);
    assert.equal(info.manufacturer, 'Fairphone');
    assert.equal(info.build?.status, 'NOT_APPROVED');
    assert.equal(info.build?.verifiedBootHash, undefined);
    assert.deepEqual(info.raw, { '1': 32, '3': 'Fairphone', '5': { '1': 'NOT_APPROVED' } });
  });

  it('rejects a value which is not a map', () => {
    assert.throws(() => parseProvisioningInfo(Buffer.from('83010203', 'hex')), /not a CBOR map/);
  });
});

describe('describeProvenance', () => {
  it('describes a remotely provisioned key of a custom OS, not approved by the RKP servers', () => {
    const chain = readChain('fairphone-fp6-eos-tee-ec-rkp.pem');
    const info = describeProvenance(chain, 2);
    assert.equal(info.rootType, 'rkp');
    assert.equal(info.rootKey, 'google-ec-p384');
    assert.equal(info.intermediateCaIndex, 2);
    assert.equal(
      info.intermediateCaSpkiSha256,
      'df125022f4b4f61936eb210a9ab775dc1dd9a3ee16cd456e151dc7a91417a7c1'
    );
    assert.equal(info.provisioningInfo?.manufacturer, 'Fairphone');
    assert.equal(info.provisioningInfo?.build?.status, 'NOT_APPROVED');
    assert.equal(info.provisioningInfoBootHashMatches, undefined);
    assert.equal(info.provisioningInfoError, undefined);
  });

  it('describes a remotely provisioned key of an approved stock build', () => {
    const chain = readChain('google-komodo-sb-ec-rkp-approved.pem');
    const hash = '7f0465106a204ce68729f23a4be3aa178e232f28b7b973ff5b5b70cef00e4532';
    const info = describeProvenance(chain, 2, hash);
    assert.equal(info.rootType, 'rkp');
    assert.equal(info.provisioningInfo?.manufacturer, 'Google');
    assert.deepEqual(info.provisioningInfo?.build, {
      status: 'APPROVED',
      verifiedBootHash: hash,
      status3: 'APPROVED',
      fingerprint: 'google/komodo/komodo:17/CP4A.261105.040.A1/16581829:user/release-keys',
      formFactor: 'PHONE',
    });
    assert.equal(info.provisioningInfoBootHashMatches, true);
    assert.equal(describeProvenance(chain, 2, '00'.repeat(32)).provisioningInfoBootHashMatches, false);
  });

  it('describes a factory provisioned key rooted at the RSA root', () => {
    const chain = readChain('motorola-g71-tee-rsa-factory.pem');
    const info = describeProvenance(chain, 1);
    assert.equal(info.rootType, 'factory');
    assert.equal(info.rootKey, 'google-rsa-4096');
    assert.equal(info.intermediateCaIndex, 1);
    assert.equal(
      info.intermediateCaSpkiSha256,
      'c0a599a6ffa1a4135ac15e497d434507f2b2f0c5987e9f29085b65211ba78e38'
    );
    assert.equal(info.provisioningInfo, undefined);
  });

  it('recognizes the remotely provisioned keys rooted at the RSA root', () => {
    const info = describeProvenance(readChain('google-caiman-tee-ec-rkp.pem'), 1);
    assert.equal(info.rootType, 'rkp');
    assert.equal(info.rootKey, 'google-rsa-4096');
    assert.equal(info.provisioningInfo?.manufacturer, 'Google');
  });

  it('leaves the root key undefined when the last certificate is not signed by a Google root', () => {
    // Chain truncated after the RKP certificate, which is signed by "Droid CA3"
    const chain = readChain('fairphone-fp6-eos-tee-ec-rkp.pem').slice(0, 3);
    assert.equal(describeProvenance(chain, 2).rootKey, undefined);
  });

  it('identifies the Google root also when the chain is sent without it', () => {
    const chain = readChain('fairphone-fp6-eos-tee-ec-rkp.pem').slice(0, -1);
    assert.equal(describeProvenance(chain, 2).rootKey, 'google-ec-p384');
  });
});

describe('describeChain', () => {
  it('adds the SPKI digests and the provenance of the chain to the report', () => {
    const report = describeChain(readChain('fairphone-fp6-eos-tee-ec-rkp.pem'));
    assert.ok('chain' in report);
    assert.equal(
      report.certificates[2]?.spkiSha256,
      'df125022f4b4f61936eb210a9ab775dc1dd9a3ee16cd456e151dc7a91417a7c1'
    );
    assert.equal(report.chain?.rootType, 'rkp');
    assert.equal(report.chain?.provisioningInfo?.build?.status, 'NOT_APPROVED');
  });

  it('compares the approved verified boot hash with the one attested by the leaf', () => {
    const report = describeChain(readChain('google-komodo-sb-ec-rkp-approved.pem'));
    assert.ok('chain' in report);
    assert.equal(report.chain?.provisioningInfoBootHashMatches, true);
  });
});

describe('collectConsistencyWarnings', () => {
  const warningsOf = (name: string) => {
    const { warnings } = describeChain(readChain(name));
    assert.ok(warnings, 'the chain must be parsed');
    return warnings;
  };

  it('flags the three inconsistencies of an attestation forged with a key issued by RKP', () => {
    const warnings = warningsOf('xiaomi-raphael-evolutionx-km41-rkp-forged.pem');
    assert.equal(warnings.length, 3);
    assert.match(warnings[0] ?? '', /^Keymaster attestation record \(attestation version 4\)/);
    assert.match(warnings[1] ?? '', /green \(bootloader locked\), but the RKP servers recorded orange/);
    assert.match(warnings[2] ?? '', /build NOT_APPROVED by the RKP servers.*50d9bd0e/);
  });

  it('reads the provisioned patch level and verified boot state of the forged attestation', () => {
    const info = describeProvenance(readChain('xiaomi-raphael-evolutionx-km41-rkp-forged.pem'), 1);
    assert.equal(info.provisioningInfo?.manufacturer, 'Xiaomi');
    assert.equal(info.provisioningInfo?.provisionedPatchLevel, 20260501);
    assert.equal(info.provisioningInfo?.provisionedVerifiedBootState, 'orange');
  });

  it('flags only the not approved build of a custom OS in green state', () => {
    const warnings = warningsOf('fairphone-fp6-eos-tee-ec-rkp.pem');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0] ?? '', /build NOT_APPROVED.*9ba0f20d/);
  });

  it('does not flag an approved stock build, nor a factory provisioned key', () => {
    assert.deepEqual(warningsOf('google-komodo-sb-ec-rkp-approved.pem'), []);
    assert.deepEqual(warningsOf('motorola-g71-tee-rsa-factory.pem'), []);
    assert.deepEqual(warningsOf('google-caiman-tee-ec-rkp.pem'), []);
  });

  it('does not flag a not approved build in self-signed (yellow) state', () => {
    const chain = describeProvenance(readChain('fairphone-fp6-eos-tee-ec-rkp.pem'), 2);
    const record = {
      attestationVersion: 300,
      attestationSecurityLevel: SecurityLevel.trustedEnvironment,
      keymasterVersion: 300,
      keymasterSecurityLevel: SecurityLevel.trustedEnvironment,
      attestationChallenge: Buffer.from('challenge'),
      rootOfTrust: {
        verifiedBootKey: GRAPHENEOS_BOOT_KEY,
        deviceLocked: true,
        verifiedBootState: VerifiedBootState.selfSigned,
      },
    };
    assert.deepEqual(collectConsistencyWarnings([record], chain), []);
  });

  it('compares the provisioned verified boot state case insensitively and only when it is known', () => {
    const chain = describeProvenance(readChain('xiaomi-raphael-evolutionx-km41-rkp-forged.pem'), 1);
    const record = {
      attestationVersion: 300,
      attestationSecurityLevel: SecurityLevel.trustedEnvironment,
      keymasterVersion: 300,
      keymasterSecurityLevel: SecurityLevel.trustedEnvironment,
      attestationChallenge: Buffer.from('challenge'),
      rootOfTrust: {
        verifiedBootKey: '00'.repeat(32),
        deviceLocked: false,
        verifiedBootState: VerifiedBootState.unverified,
      },
    };
    const withUpperCase = {
      ...chain,
      provisioningInfo: chain.provisioningInfo && {
        ...chain.provisioningInfo,
        provisionedVerifiedBootState: 'ORANGE',
      },
    };
    assert.deepEqual(collectConsistencyWarnings([record], withUpperCase), []);
    const unknown = {
      ...chain,
      provisioningInfo: chain.provisioningInfo && {
        ...chain.provisioningInfo,
        provisionedVerifiedBootState: undefined,
      },
    };
    assert.deepEqual(collectConsistencyWarnings([record], unknown), []);
  });

  it('flags a Keymaster record of the app attest key too', () => {
    const chain = describeProvenance(readChain('google-komodo-sb-ec-rkp-approved.pem'), 2);
    const base = {
      attestationSecurityLevel: SecurityLevel.strongBox,
      keymasterSecurityLevel: SecurityLevel.strongBox,
      attestationChallenge: Buffer.from('challenge'),
    };
    const leaf = { ...base, attestationVersion: 300, keymasterVersion: 300 };
    const attestKey = { ...base, attestationVersion: 4, keymasterVersion: 41 };
    const warnings = collectConsistencyWarnings([leaf, attestKey], chain);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0] ?? '', /attestation version 4/);
  });
});
