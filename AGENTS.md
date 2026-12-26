# ky-primitives

## Purpose and ownership

Shared security primitives for the Ky suite. Package contracts and usage live in
[README.md](README.md); `offsite/` is a separately versioned nested module.

## Local contracts

- `s3` owns the shared, standard-library-only primary object/version wire client. Products retain sealing, caches, authorization, quota and provider replica/retention policy; see `s3/AGENTS.md` and `docs/S3.md`.
- Keep the root module's dependency budget and package import boundary enforced by
  `nodeps_test.go`. `oidcverify` remains standard-library-only.
- `docs/STRONG-CRYPTO.md` owns the library's supported key/TLS configuration.
  Preserve ordinary TLS trust/hostname verification and the existing application
  formats; do not replace those with a pin-only verifier or claim FIPS certification.
- `password.DummyHash` mints through the derivation budget, returns `ErrBusy` when shed,
  keeps only a successful mint and verifies false for every input. `DummyVerify` is
  deprecated (it cannot report a shed check) and kept working; new callers verify against
  `DummyHash` instead.
- `totp.Code` and `totp.Validate` refuse decoded secrets below 16 bytes; generated
  secrets stay 20 bytes. Callers preserve weak legacy records and require issuer
  re-enrolment rather than rewriting or dropping them.
- `offsite` SFTP uses only supported SSH algorithms, RSA keys of at least 2048 bits
  and non-SHA-1 RSA authentication/certificate signatures; host pins never waive
  key strength. SMB remains an explicit compatibility destination outside the
  strong-cryptography profile documented in `offsite/README.md`.
- `netallow` matches only an address the caller already resolved through its
  trusted-proxy handling; it never reads a forwarding header. Keep the /16 and /48
  breadth floors and the loopback refusal.
- `iphash` holds its 32-byte HMAC-SHA256 key in memory only, rotates it automatically
  every 24 hours on a cancellable timer (zeroing the old key even when idle, with an
  access-time fallback and `Close()` for cleanup), canonicalizes IPv4/IPv6/host:port
  inputs, and returns `""` for invalid or post-`Close` inputs. `logging` excludes raw
  `remote_ip`, `user_agent` and `qname` from the default vocabulary in favor of
  `logging.IPHash`.
- Dependency-only changes count as releases in the module they affect. Choose the
  version against that module's last tag, include its release notes, and report the
  published tag before describing the update as released.
- Before a root or offsite module tag, update `CHANGELOG.md` with the released
  changes, upgrade/format impact, migration steps and known vulnerability IDs.
  Keep the two version streams and unpublished source changes separate.
- `applysetup` owns shared installer boundaries and opt-in immutable Linux metadata
  staging; products retain envelope validation, credential generation and native setup.
- `xwing` wire format (`0x01 ‖ enc ‖ ct`) and `xwing/testdata/vectors.json` are a cross-language
  contract: change them only with a new version byte, and keep `recoverykey` byte-identical.
- `keyringhandoff.MarshalTranscript`, `HandoffTranscript`, and `keyringhandoff/testdata/vectors.json`
  are a cross-language contract pinned to ECMAScript `JSON.stringify` UTF-8 bytes (never escaping
  `/`, `&`, `<`, `>`, non-ASCII, `U+2028`, or `U+2029`) and rejecting invalid UTF-8 / lone
  UTF-16 surrogates (`U+D800..U+DFFF`).
- `keyring1` is the Go side of ky-ui's `sealEnvelope`/`openEnvelope`; the format is a cross-language
  contract with envelopes already stored by the apps, so never change it, only add a version byte.
  `keyring1/testdata/keyring.js` is ky-ui's `src/keyring.js` unedited, named in `keyring1/testdata/README.md`:
  replace the whole file when ky-ui changes it, never patch it here.
- `kt.SafetyNumber` framing, digits and QR text (v1) and `kt/testdata/safety-number.json` are a
  cross-language contract for every app: change them only with a new `SafetyDomain` version.
  `VerifyQR` reads only the digest from a QR, never a peer identifier, URL or key.
- `oidcverify.VerifyLogout` returns logout-only claims. Share signature/JWKS verification
  with authentication while retaining separate purpose checks; logout tokens must fail
  `Verify`, `VerifyWithNonce`, and `Middleware`. `LogoutClaims.Reason` is advisory: a missing or
  mistyped `ky_reason` is empty and never fails the logout.
- `hybridsig` keeps kyguard's construction and its tagged encodings; `hybridsig/testdata/vectors.json`
  is a cross-language contract. A new algorithm gets a new tag, never a reinterpreted one.
- `addresskey` v1 is frozen down to every packet byte, signatures included, and `addresskey/testdata/address-key-v1.json`
  is a cross-language contract: mail already encrypted opens only if the same key comes out again. Never edit a published
  vector; a change is a new version beside v1. Don't replace its packet code or its derivation with a library's key generation.
- `recoveryclient.LoadRecoveryKey` validates retained custodian topology at the persistence-read boundary (`2 <= k <= n <= 255`) without repairing missing or corrupt pins/settings.
- `suitedir` follows KyIdentity-server `docs/SUITE-DIRECTORY.md`. It validates at the
  boundary: invalid apps and people without a sub or email are dropped, a peer needs an HTTPS URL and a 32-byte secret;
  malformed suite groups are dropped and archived ones carry no members, so apps archive only on an explicit state.
  `Orgs` instead fails the call on any malformed org, so an app's `since` never passes an org it did not apply.
  The one lenient field is `Org.Export` (`OptIn`): only a JSON `true` sets it, anything else is false and never an error.
  Keep that in the field's own type, since KyPost decodes the feed itself with `Org` embedded.
  `GroupChanges` likewise fails the page on any malformed or out-of-order group, and its `Position` is stored only after the page is applied.
  `Erased` validates every notice and its revision cursor before returning any. After a restore,
  apps replay erasures from zero until empty, checkpointing only notices they have applied.
  A regioned peer (`Peer.Regions`) is reached only through `URLFor(org's HomeRegion)`, never its `URL`; a malformed
  or empty `regions` fails `Peer`, so a dropped entry cannot turn a regioned peer into a one-URL one.
  `ReportStorage` validates an entire bounded report batch and response against the submitted orgs,
  sequences, bytes and requested grant. Missing/null figures fail the call. Products own durable
  report snapshots, retries, grant expiry from request time and stale-sequence operator recovery.
  `StoragePool` reads the user's org pool for the account footer (display only, never a write check);
  its 404 `not_found` is `ErrNoPool` (no meter), and a missing, null or negative figure fails the call.
  HTTPS issuer (loopback http for tests), no redirects, bounded body; no caching.
- REUSE: `REUSE.toml` names every file's license and copyright; `LICENSES/` holds the
  texts. Copied third-party files (e.g. `recoverykey/testdata/xwing-vector.json`) keep
  their original license via an override entry; never relabel them MIT. CI runs `reuse lint`.
- Receivers own durable replay prevention and session invalidation. Preserve the
  issuer/client/session scope and the leeway-inclusive replay cutoff documented under
  the Back-channel logout section of [docs/IDENTITY.md](docs/IDENTITY.md#back-channel-logout); verification alone never claims offboarding.
- `syncauth.Middleware` returns retryable 503 for an authenticated duplicate still
  running in the same middleware instance. Failed processing releases a Forgetter
  guard before pending state is cleared. The memory guard validates timestamps and
  expiry under one lock using Verify's clock and complete acceptance window;
  custom guards retain that responsibility and cross-process durability.

## Verification

- Merge gate `vulncheck` requires every application CI job in `.github/workflows/ci.yml` to succeed on pull requests and merge-queue candidates.

Use the build, vet, race-test and vulnerability commands in `.github/workflows/ci.yml`.
Both modules also run fresh race tests with `GODEBUG=fips140=on`. The root
`TestStrongTLSProfile` uses separate processes and actual verified TLS handshakes
to check the configured certificate-chain floors alongside accepted modern keys.
For OIDC changes, run `go test -race ./oidcverify`; keep clock-boundary tests deterministic
and use signed tokens against the HTTPS JWKS fixture for trust-boundary regressions.

## Child DOX Index

- `s3/AGENTS.md`: signed HTTPS object/version transport, pagination and explicit erasure.
- `applysetup/AGENTS.md`: container-local installer bundle/capability/report boundaries.
