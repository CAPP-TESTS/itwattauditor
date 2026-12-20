import { before, describe, it } from 'node:test';
import * as assert from 'node:assert/strict';

import { getConfig } from '../src/config';
import { getStatus } from '../src/service';
import {
  createAttestation,
  createTestRoot,
  grapheneOsParams,
  testOptions,
  verifyEncoded as verifyAttestation,
  type TestRoot,
} from './helpers';

// A verified boot key which is in neither the GrapheneOS nor the iodéOS list
const EXTRA_BOOT_KEY = 'ab'.repeat(32);

describe('Additional verified boot keys (EXTRA_TRUSTED_BOOT_KEYS)', () => {
  let root: TestRoot;

  before(async () => {
    root = await createTestRoot();
  });

  it('accepts a self-signed OS with a configured key and reports it as custom', async () => {
    const { encoded } = await createAttestation(
      root,
      grapheneOsParams({ verifiedBootKey: EXTRA_BOOT_KEY })
    );
    const result = await verifyAttestation(
      encoded,
      testOptions(root, { extraBootKeys: new Set([EXTRA_BOOT_KEY]) })
    );
    assert.equal(result.os, 'custom');
  });

  it('rejects the key when it is not configured', async () => {
    const { encoded } = await createAttestation(
      root,
      grapheneOsParams({ verifiedBootKey: EXTRA_BOOT_KEY })
    );
    await assert.rejects(
      verifyAttestation(encoded, testOptions(root)),
      /Verified boot key is not allowed/
    );
  });

  it('requires an attest key, as for GrapheneOS and iodéOS', async () => {
    const { encoded } = await createAttestation(
      root,
      grapheneOsParams({ verifiedBootKey: EXTRA_BOOT_KEY }),
      { attestKey: null }
    );
    await assert.rejects(
      verifyAttestation(encoded, testOptions(root, { extraBootKeys: new Set([EXTRA_BOOT_KEY]) })),
      /An attest key is required/
    );
  });

  it('keeps the signed lists first when a key is also configured', async () => {
    const { encoded } = await createAttestation(root, grapheneOsParams());
    const grapheneOsKey = grapheneOsParams().verifiedBootKey.toLowerCase();
    const result = await verifyAttestation(
      encoded,
      testOptions(root, { extraBootKeys: new Set([grapheneOsKey]) })
    );
    assert.equal(result.os, 'grapheneos');
  });

  it('reads the keys from the environment, with colons and uppercase', () => {
    const colons = EXTRA_BOOT_KEY.toUpperCase().match(/../g)?.join(':');
    const config = getConfig({ EXTRA_TRUSTED_BOOT_KEYS: ` ${colons} , ${'cd'.repeat(32)}` });
    assert.deepEqual(config.extraTrustedBootKeys, [EXTRA_BOOT_KEY, 'cd'.repeat(32)]);
    assert.deepEqual(getConfig({}).extraTrustedBootKeys, []);
  });

  it('ignores the values which are not SHA-256 fingerprints and keeps the others', () => {
    const config = getConfig({
      EXTRA_TRUSTED_BOOT_KEYS: `abcd, ${EXTRA_BOOT_KEY}, sha1:${'ef'.repeat(20)}`,
    });
    assert.deepEqual(config.extraTrustedBootKeys, [EXTRA_BOOT_KEY]);
    assert.deepEqual(config.ignoredExtraTrustedBootKeys, ['abcd', `sha1:${'ef'.repeat(20)}`]);
  });

  it('reports the configured and the ignored values in the status', async () => {
    const config = getConfig({ EXTRA_TRUSTED_BOOT_KEYS: `abcd,${EXTRA_BOOT_KEY}` });
    const { body } = await getStatus({
      config,
      verificationOptions: { trustedSelfSignedBootKeys: new Set() },
    });
    assert.deepEqual((body as Record<string, unknown>).extraTrustedBootKeys, {
      keys: 1,
      ignored: ['abcd'],
    });
  });
});
