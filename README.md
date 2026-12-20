# ITW Att Auditor - Device+OS integrity fallback tests

An Android app (_Kotlin_) and a test backend (_Node.js_) which replicate the **hardware key attestation fallback** developed for IT-Wallet's IO App implementation in the forks of the io-wallet, io-react-native-integrity, io-react-native-wallet and io-app repos.

Unlike the example app and backend of io-react-native-integrity, **Google Play Integrity is not used at all** = the fresh hardware key attestation is always the integrity proof, as done by the Wallet Provider when the Play Integrity token is missing or not valid.

The app is meant for tests with real devices running GrapheneOS or devices which don't get the Play Integrity device verdict.

> This is a test tool, not a production service: see [Limits](#limits).

---------

## Flow

| Step | App | Backend |
| --- | --- | --- |
| Registration (wallet instance creation) | `GET /api/challenge`, then generates an **app attest key** (_Android 12+_) and the **hardware key** attested by it, both with the challenge (_StrongBox, TEE as fallback_). Without attest key support, or if its generation fails, the hardware key is generated without it. | `POST /api/register` verifies the key attestation and returns a signed **registration token** which pins the hardware key, the attest key and the device state (_verified boot state and key_). |
| Assertion (WIA / KA request) | `GET /api/challenge`, signs the client data (_with the challenge_) with the hardware key and generates a **fresh key attestation** of a temporary key, attested by the same attest key, with the SHA-256 hex digest of the client data as challenge. | `POST /api/assert` verifies the signature and the fresh attestation (_fallback checks below_). |
| Local attestation | Generates a key attestation with a random challenge, without backend, only to export the chain. | – |

\
Key attestation policy (registration and fresh attestations), following the [GrapheneOS attestation compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide) :

- chain rooted at a Google Hardware Attestation Root CA (RSA root and "Key Attestation CA1" ECDSA root), no certificate revoked in the [Google status list](https://android.googleapis.com/attestation/status)
- hardware backed (TEE or StrongBox), generated key, expected challenge, package name (`ANDROID_PACKAGE_NAMES`)
- **locked bootloader** and verified boot state:
  - `Verified` (green, stock OS)
  - `SelfSigned` (yellow) only with a verified boot key in the **GrapheneOS allowlist** ([attestation.json](https://grapheneos.org/attestation.json) verified with the pinned GrapheneOS SSH key, refreshed every 24 hours, with a bundled snapshot as fallback) or in the **iodéOS allowlist** ([attestation.json](https://gitlab.iode.tech/ota/ota/-/tree/master/signing) verified with the pinned iodé minisign key, the one which signs the iodéOS builds, with the same refresh, snapshot and anti-downgrade rules) or among the keys configured in `EXTRA_TRUSTED_BOOT_KEYS`, a trusted app signing certificate (`ANDROID_SIGNATURE_DIGESTS`) and an app attest key
  - `Unverified` and `Failed` are rejected
- the app attest key, if any, must have only the `ATTEST_KEY` purpose and the same security level, root of trust and app of the attested key
- no patch level is enforced

\
Fallback checks of the assertions, as in the Wallet Provider :

1. the client data is signed by the registered hardware key
2. the device has been registered with an attest key: without it (e.g. Android 8-11) the Wallet Provider requires Play Integrity, so the assertion is rejected
3. the app signing certificate digests are configured and the fresh attestation reports one of them, for any verified boot state
4. the fresh attestation satisfies the policy above, with the SHA-256 hex digest of the client data as challenge, and is **signed by the registered attest key**, which prevents relaying an attestation of another device
5. same verified boot state and key of the registration

Every response includes a readable **report** of the attestation records (security level, root of trust, patch levels, app id, attest key), also when the verification fails, to diagnose the rejected devices.

The report also lists **warnings**, which don't change the result but flag what the io-wallet Wallet Provider would reject, with the same reason. Currently: a verified (green) or self-signed (yellow) OS whose verified boot key is a public AVB test key, of AOSP or of a manufacturer (`backend/src/avbTestKeys.ts`, aligned with io-wallet), e.g. `VerifiedBootKey of the verified OS is a public AOSP test key (external/avb/test/data/testkey_rsa2048.pem): 22de3994…`. The Local attestation export doesn't go through the backend, so it has no warnings.

The validity of the leaf and of the root certificate is not enforced, as in io-wallet, and is reported as a warning instead: the root is trusted by its public key (many devices still send the old Google RSA root certificate, expired on 2026-05-24 but with the same key of the current ones) and the dates of the leaf come from the device clock or are fixed by KeyMint. The intermediate certificates must be valid.

The report also warns about **inconsistencies between the attestation records and the provenance of the chain**, typical of an attestation forged in software with a key issued by the Remote Key Provisioning (RKP) servers to another device (`collectConsistencyWarnings` in `backend/src/report.ts`). They are warnings only, to assess them before turning them into checks without rejecting the stock builds that the RKP servers have not approved yet:

- a Keymaster record (attestation version below 100) in a chain issued by RKP, which requires KeyMint;
- a verified boot state different from the one recorded by the RKP servers when the key was provisioned (`provisionedVerifiedBootState`, e.g. `orange` for an unlocked bootloader);
- a verified (green) state with a build `NOT_APPROVED` by the RKP servers: not a certified stock build, so either a custom OS whose key belongs in an m2m allowlist (e.g. /e/OS) or a forged attestation.

The report also describes the **provenance of the chain** (`chain`, `backend/src/chainInfo.ts`), which doesn't change the result either:

- `rootType`: `rkp` when the attestation key has been issued by the Google Remote Key Provisioning servers ("Droid CA" intermediates), `factory` when it has been injected in the factory (keybox) and is signed by the manufacturer's intermediates;
- `rootKey`: the Google root which signs the chain, `google-rsa-4096` or `google-ec-p384` ("Key Attestation CA1");
- `intermediateCaSpkiSha256`: the SHA-256 of the SubjectPublicKeyInfo of the first certificate above the attestation records. With a factory provisioned key it is the batch certificate, shared by a model or a production batch, so it can be listed per device; with RKP it is specific to the device and rotates. Every certificate of the report also has its `spkiSha256`;
- `provisioningInfo`: the RKP provisioning information extension (`1.3.6.1.4.1.11129.2.1.30`, CBOR), with the manufacturer registered with the RKP servers and, in the `build` map, their evaluation of the running build: `APPROVED` with the verified boot hash and the fingerprint of the build for the stock OSes, `NOT_APPROVED` without them for the custom OSes (e.g. GrapheneOS, /e/OS). The names of the `build` fields are inferred from real chains; the whole map is kept in `raw`;
- `provisioningInfoBootHashMatches`: whether the approved verified boot hash is the one attested by the leaf.
- `provisioningInfo.provisionedPatchLevel` and `provisioningInfo.provisionedVerifiedBootState`: the fields 7 and 8 of the extension, a patch level and the verified boot state recorded by the RKP servers when the key was provisioned (names inferred from a single chain).

----------

## Exporting the attestation chains

Every step (_registration, assertion, local attestation_) is recorded in the app private storage, also when it fails with an error (_from version 0.1.1_). **Share ZIP** and **Save ZIP…** export them as a ZIP file:

- `device.json`: device model, OS build fingerprint, security patch, SoC, capabilities, the state reported by the bootloader (`bootState`: verified boot state, lock state, vbmeta digest) and app signing certificate digests (no hardware identifiers)
- one folder per step with `cert_N.der` (from the attested key `cert_0`; with an attest key, `cert_1` is the attest key certificate), `chain.pem` and `step.json` (challenge, request and backend response)
- a failed step has the `-failed` suffix: its `step.json` has the `phase` where it stopped (_challenge, signature, key generation, backend request_) and the `error`, with class, message, causes, the errors of the fallbacks which failed before (_e.g. StrongBox or app attest key_), the Keystore error code (_Android 13+_) and the first stack frames, plus the chain and the request only if they were generated before. This is meant for the devices whose TEE doesn't produce a key attestation, e.g. some Qualcomm devices relocked with a custom AVB key: the error tells where the attestation fails

\
The ZIP is created only on the device and leaves it only when the user shares it (_e.g. by email or instant-messagin_) or saves it (_e.g. in Downloads_). The chains are not stored on the server, because:

- an attestation chain processed together with a user account is personal data: keeping it only on the device, under the user's control, avoids retention, access control and GDPR duties on the test backend
- Vercel functions have NO persistent storage: uploads would need an external store and an authentication of the uploads, otherwise anyone could fill or read it
- the backend response, with its verification report, is already included in the ZIP

--------

## Backend

```bash
cd backend
npm install
npm test            # unit and end-to-end tests with synthetic and real chains
npm run dev         # local server on http://localhost:3000 (PORT to change it)
```

Endpoints: `GET /api/challenge`, `POST /api/register`, `POST /api/assert`, `GET /api/status`.

\
Environment variables:

| Variable | Required | Description |
| --- | --- | --- |
| `SERVER_SECRET` | on Vercel | At least 32 random characters, used to sign the challenges and the registration tokens (HMAC-SHA256), e.g. `openssl rand -base64 48`. Locally a random secret is generated at startup. |
| `ANDROID_SIGNATURE_DIGESTS` | for GrapheneOS and the assertions | Comma separated SHA-256 digests (hex, colons allowed) of the app signing certificates. The app shows its digest and can copy it. |
| `ANDROID_PACKAGE_NAMES` | no | Comma separated package names, `it.capptests.itwattauditor` by default. |
| `CHALLENGE_TTL_SECONDS` | no | Validity of the challenges, 300 by default. |
| `GRAPHENEOS_ALLOWED_SIGNERS` | no | Overrides the pinned GrapheneOS `allowed_signers`, after a key rotation: the content of the file, one key per line. Ed25519 and ECDSA (P-256, P-384, P-521) keys are supported. |
| `EXTRA_TRUSTED_BOOT_KEYS` | no | Comma separated SHA-256 fingerprints (hex, colons allowed) of the verified boot keys of other self-signed OSes to accept, for your own tests, e.g. with an OS which doesn't publish a signed list. They follow the same rules of the GrapheneOS and iodéOS keys (locked bootloader, app signing certificate, app attest key, AVB test key warnings), and the device is reported as `custom`. A value which is not a SHA-256 fingerprint is ignored, logged and listed by `/api/status`, without affecting the other keys. |
| `IODEOS_MINISIGN_PUBLIC_KEY` | no | Overrides the pinned iodé minisign public key, after a key rotation: the base64 key line of `minisign.pub` (or the whole file). Verify the new key with its OpenPGP signature (`minisign.pub.sig`, key of dev@iode.tech) first. |

### Deployment on Vercel

1. Import the repository in Vercel and set **Root Directory** to `backend` (framework preset "Other", no build command).
2. Add `SERVER_SECRET` and `ANDROID_SIGNATURE_DIGESTS` in *Settings → Environment Variables*.
3. Deploy, then check `https://<project>.vercel.app/api/status`.

## Android app

Requirements: JDK 17+ and the Android SDK (platform 36).

```bash
cd android
./gradlew assembleDebug -Pitwattauditor.serverUrl=https://<project>.vercel.app
# app/build/outputs/apk/debug/app-debug.apk
```

The backend URL can also be entered in the app. The debug build allows cleartext HTTP, e.g. `http://<LAN IP>:3000` with the local server.

The digest checked by the backend is the one of the certificate which signs the APK: each debug keystore has its own one. For a stable digest, build a release APK with your keystore:

```bash
keytool -genkeypair -v -keystore itwattauditor.jks -alias itwattauditor -keyalg EC -groupname secp256r1 -validity 10000
ITWATT_KEYSTORE_FILE=$PWD/itwattauditor.jks ITWATT_KEYSTORE_PASSWORD=... ITWATT_KEY_ALIAS=itwattauditor ITWATT_KEY_PASSWORD=... \
  ./gradlew assembleRelease
```

The **Android app** GitHub workflow builds the APK as an artifact: with the `ITWATT_KEYSTORE_BASE64` (`base64 -w0 itwattauditor.jks`), `ITWATT_KEYSTORE_PASSWORD`, `ITWATT_KEY_ALIAS` and `ITWATT_KEY_PASSWORD` repository secrets it builds the signed release APK, otherwise a debug APK whose digest changes at every run. It can be started manually with a default backend URL.

### Test on a device

1. Install the APK, enter the backend URL and copy the app signing digest into `ANDROID_SIGNATURE_DIGESTS` on the backend.
2. **1. Register**: GrapheneOS and iodéOS require a locked bootloader and an app attest key; stock devices are accepted with the `Verified` state. The response reports the verified OS (`stock`, `grapheneos` or `iodeos`).
3. **2. Assert**: the assertion is accepted only through the fresh attestation signed by the registered attest key.
4. **Share ZIP** / **Save ZIP…** to collect the chains and the reports.

-----------

## Limits

- The challenges are stateless (_HMAC with expiry_): without a storage they can't be consumed, so they can be replayed until they expire. The Wallet Provider consumes them.
- The registration token replaces the wallet instance stored by the Wallet Provider: it can't be revoked before the secret changes.
- The app uses its own package name and signing certificate, not the IO app ones.

----------

## Credits

The attestation policy, ASN.1 parsing, SSHSIG verification, GrapheneOS allowlist and test fixtures are adapted from the reference backend of the [io-react-native-integrity](https://github.com/pagopa/io-react-native-integrity) fork (MIT, Copyright PagoPA). 

See [backend/test/fixtures/README.md](backend/test/fixtures/README.md) for the sources of the real attestation chains.
