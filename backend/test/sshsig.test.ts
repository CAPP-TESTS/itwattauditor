import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as crypto from 'crypto';
import { verifySshSignature } from '../src/sshsig';
import { readFixture } from './helpers';

const PRINCIPAL = 'test@example.com';
const NAMESPACE = 'attestation keys';

const sshString = (value: Buffer | string) => {
  const data = Buffer.isBuffer(value) ? value : Buffer.from(value, 'utf-8');
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  return Buffer.concat([length, data]);
};

// Encodes an unsigned big endian integer as an SSH mpint, adding a leading zero when the high bit is set.
const sshMpint = (value: Buffer) => {
  const trimmed = value.subarray(value.findIndex((byte) => byte !== 0));
  return sshString(
    (trimmed[0] ?? 0) >= 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed
  );
};

const CURVES = [
  {
    namedCurve: 'P-256',
    curveName: 'nistp256',
    hashAlgorithm: 'sha256',
    coordinateSize: 32,
  },
  {
    namedCurve: 'P-384',
    curveName: 'nistp384',
    hashAlgorithm: 'sha384',
    coordinateSize: 48,
  },
  {
    namedCurve: 'P-521',
    curveName: 'nistp521',
    hashAlgorithm: 'sha512',
    coordinateSize: 66,
  },
] as const;

type Curve = (typeof CURVES)[number];

/**
 * Generates an ECDSA key pair and its allowed_signers line.
 */
const generateEcdsaSigner = (curve: Curve) => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: curve.namedCurve,
  });
  const jwk = publicKey.export({ format: 'jwk' });
  const keyType = `ecdsa-sha2-${curve.curveName}`;
  const publicKeyBlob = Buffer.concat([
    sshString(keyType),
    sshString(curve.curveName),
    sshString(
      Buffer.concat([
        Buffer.from([0x04]),
        Buffer.from(jwk.x as string, 'base64url'),
        Buffer.from(jwk.y as string, 'base64url'),
      ])
    ),
  ]);
  return {
    allowedSigners: `${PRINCIPAL} ${keyType} ${publicKeyBlob.toString('base64')}`,
    keyType,
    privateKey,
    publicKeyBlob,
  };
};

/**
 * Signs a message in the SSHSIG format with an ECDSA key, as `ssh-keygen -Y sign` does.
 */
const signEcdsa = (
  curve: Curve,
  signer: ReturnType<typeof generateEcdsaSigner>,
  message: Buffer,
  namespace = NAMESPACE
) => {
  const hashAlgorithm = 'sha512';
  const signedData = Buffer.concat([
    Buffer.from('SSHSIG', 'utf-8'),
    sshString(namespace),
    sshString(''),
    sshString(hashAlgorithm),
    sshString(crypto.createHash(hashAlgorithm).update(message).digest()),
  ]);
  const signature = crypto.sign(curve.hashAlgorithm, signedData, {
    key: signer.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  const r = signature.subarray(0, curve.coordinateSize);
  const s = signature.subarray(curve.coordinateSize);
  const signatureBlob = Buffer.concat([
    sshString(signer.keyType),
    sshString(Buffer.concat([sshMpint(r), sshMpint(s)])),
  ]);
  const version = Buffer.alloc(4);
  version.writeUInt32BE(1, 0);
  const blob = Buffer.concat([
    Buffer.from('SSHSIG', 'utf-8'),
    version,
    sshString(signer.publicKeyBlob),
    sshString(namespace),
    sshString(''),
    sshString(hashAlgorithm),
    sshString(signatureBlob),
  ]);
  const lines = blob.toString('base64').match(/.{1,70}/g) ?? [];
  return [
    '-----BEGIN SSH SIGNATURE-----',
    ...lines,
    '-----END SSH SIGNATURE-----',
  ].join('\n');
};

describe('verifySshSignature with ECDSA keys', () => {
  const message = Buffer.from('{"verifiedBootKeys":[],"timestamp":1}');

  it('verifies a signature made by ssh-keygen with an ECDSA P-521 key', () => {
    // Signed with `ssh-keygen -Y sign -n "attestation keys"` and a test only key
    assert.doesNotThrow(() =>
      verifySshSignature({
        message: Buffer.from(readFixture('sshsig-p521-message.json')),
        armoredSignature: readFixture('sshsig-p521-message.json.sig'),
        allowedSigners: readFixture('sshsig-p521-allowed_signers'),
        principal: PRINCIPAL,
        namespace: NAMESPACE,
      })
    );
  });

  for (const curve of CURVES) {
    it(`verifies the signatures of an ECDSA ${curve.namedCurve} key`, () => {
      const signer = generateEcdsaSigner(curve);
      // Several signatures cover r and s values of different lengths
      for (let i = 0; i < 20; i++) {
        assert.doesNotThrow(() =>
          verifySshSignature({
            message,
            armoredSignature: signEcdsa(curve, signer, message),
            allowedSigners: signer.allowedSigners,
            principal: PRINCIPAL,
            namespace: NAMESPACE,
          })
        );
      }
    });
  }

  it('rejects a tampered message signed with an ECDSA key', () => {
    const curve = CURVES[2];
    const signer = generateEcdsaSigner(curve);
    assert.throws(
      () =>
        verifySshSignature({
          message: Buffer.from('{"verifiedBootKeys":[],"timestamp":2}'),
          armoredSignature: signEcdsa(curve, signer, message),
          allowedSigners: signer.allowedSigners,
          principal: PRINCIPAL,
          namespace: NAMESPACE,
        }),
      /Invalid SSH signature/
    );
  });

  it('rejects an ECDSA signature with another namespace', () => {
    const curve = CURVES[2];
    const signer = generateEcdsaSigner(curve);
    assert.throws(
      () =>
        verifySshSignature({
          message,
          armoredSignature: signEcdsa(curve, signer, message, 'file'),
          allowedSigners: signer.allowedSigners,
          principal: PRINCIPAL,
          namespace: NAMESPACE,
        }),
      /Unexpected SSH signature namespace: file/
    );
  });

  it('rejects an ECDSA signature made by a key which is not allowed', () => {
    const curve = CURVES[2];
    const signer = generateEcdsaSigner(curve);
    const other = generateEcdsaSigner(curve);
    assert.throws(
      () =>
        verifySshSignature({
          message,
          armoredSignature: signEcdsa(curve, signer, message),
          allowedSigners: other.allowedSigners,
          principal: PRINCIPAL,
          namespace: NAMESPACE,
        }),
      /not been made by an allowed signer/
    );
  });

  it('verifies an ECDSA signature when allowed_signers also contains an Ed25519 key', () => {
    const curve = CURVES[2];
    const signer = generateEcdsaSigner(curve);
    const ed25519 =
      'test@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE';
    assert.doesNotThrow(() =>
      verifySshSignature({
        message,
        armoredSignature: signEcdsa(curve, signer, message),
        allowedSigners: `${signer.allowedSigners}\n${ed25519}\n`,
        principal: PRINCIPAL,
        namespace: NAMESPACE,
      })
    );
  });
});
