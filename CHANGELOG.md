# Release notes

The root Go module and the nested `offsite` module have separate versions. These
human summaries were reconstructed from the published tags and source history on
2026-10-26; they do not claim the original tags shipped with release notes. Tags
are unchanged. Read [verification instructions](docs/VERIFYING-RELEASES.md) before
selecting a version. This history describes older behavior, not a recommendation
to deploy a superseded version.

Before tagging either module, add its changes, compatibility impact and any
required migration here. Name known vulnerability identifiers when applicable.
Keep unpublished changes separate from tagged releases.

## Unreleased source changes

### Root module — pending

- Root (minor): new `addresskey` package (Go 1.27): calculates the OpenPGP keys of a mail address, v4 (Ed25519, X25519) and
  v6 (ML-DSA-65+Ed25519, ML-KEM-768+X25519), from one 32-byte secret with HKDF-SHA-512, as whole packets that are always the
  same bytes. `addresskey/testdata/address-key-v1.json` is the contract for other languages. Standard library only; additive.
  `CheckV4` and `CheckV6` read such a certificate without the secret and accept only that form, byte for byte.

- Root (minor): `s3.NewWithClock` replaces the clock that dates request signatures, for tests and tools
  only; `s3.New` and `s3.Config` are unchanged. The new command `cmd/s3agecheck` uses it to check that a
  provider refuses an upload signed 20 minutes ago ([docs/S3.md](docs/S3.md)). Standard library only; additive.

### offsite/v0.3.1 — pending

- Refresh AWS SDK Go v2 to `v1.51.1`, SFTP to `v1.13.13`, `golang.org/x/crypto` to `v0.62.0`, `golang.org/x/net` to `v0.65.0` (`GO-2026-7051`), and their Smithy dependencies. Public APIs and backup formats remain unchanged; no configuration or data migration is required. This patch version is planned against the last `offsite/v0.3.0` tag and is not yet published. SFTP `v1.13.13` includes the upstream fix for [GHSA-2cq8-f6vp-3rjq](https://github.com/pkg/sftp/security/advisories/GHSA-2cq8-f6vp-3rjq), an authenticated-client crash in its RequestServer. The production offsite adapter uses only the SFTP client API; the server API appears in test fixtures.

## Root module

### [v0.16.0 — 2026-12-24](https://github.com/Busnes-app/ky-primitives/tree/v0.16.0)

Based on `v0.15.0`. Adds the `keyring1` package, which seals and opens `keyring/1` envelopes in Go, and `oidcverify.LogoutClaims.Reason`, the issuer's optional reason in a back-channel logout token. Dependencies are the same as in `v0.15.0`. Existing calls and stored formats do not change, and upgrading needs no migration; apps opt in to the additions. The nested `offsite` module remains on its separate version stream (`offsite/v0.3.0`).

- Root (minor): `keyring1.Seal` and `keyring1.Open` write and read the `keyring/1` envelope of
  ky-ui's `src/keyring.js`: AES-256-GCM under a key derived with HKDF-SHA-256 from the app's
  32-byte subkey. App, organisation, user, purpose and key version are authenticated. An
  envelope has no date and no counter, so noticing an older one is the caller's job. Plaintexts
  are limited to 1 MiB and text fields to 1 KiB; `keyring.js` has no such limits. Additive.
- Root (minor): `oidcverify.LogoutClaims.Reason` carries the issuer's optional top-level
  `ky_reason` claim from a back-channel logout token, exactly as sent. It is empty when the claim
  is missing or not a string; neither fails the logout. Receivers treat an empty or unknown
  reason as an ordinary sign-out. Additive: which tokens are accepted does not change. Code that
  builds `LogoutClaims` without field names has to name them.

### [v0.15.0 — 2026-12-23](https://github.com/Busnes-app/ky-primitives/tree/v0.15.0)

Based on `v0.14.0`. Adds `password.DummyHash` for reject paths without a stored hash and deprecates `password.DummyVerify`, adds the org feed's export-only sign-in flag (`suitedir.Org.Export`), accepts the app label `kypost` for safety numbers (`kt.SafetyNumber`), and refreshes root dependencies (`golang.org/x/crypto` `v0.62.0`, `golang.org/x/net` `v0.65.0`). Existing calls and stored formats do not change, and upgrading needs no migration; apps opt in to the additions. The nested `offsite` module remains on its separate version stream (`offsite/v0.3.0`).

- Root (minor): `password.DummyHash() (string, error)` returns a process-wide hash, made once
  with `Hash`'s parameters from a random plaintext, for reject paths that have no stored hash
  to check. Callers pass it to `Verify` through the same code path as a real stored hash, so
  the check costs one derivation and sheds the same way. Making it uses the derivation budget
  and returns `ErrBusy` when the budget is full; a shed mint is not kept, and concurrent
  callers share one mint. It verifies false for every input. Call it once at startup, before
  accepting sign-ins, so no request pays for the mint. Additive.
- Root (deprecation): `password.DummyVerify` is deprecated because it cannot report a shed
  check. It keeps working. To migrate, replace `DummyVerify()` with
  `stored, err := password.DummyHash()` followed by `password.Verify(plaintext, stored)`, and
  handle `ErrBusy` from either call as the caller already handles it from `Verify`. No data or
  format migration is required.
- Root (minor): `suitedir.Org.Export` reads `export` from the org feed: the org's members may
  sign in to take their data out while its status keeps other sign-ins out. Only a JSON `true` sets it;
  missing (an older KyIdentity) or malformed is false and never fails `Orgs`. Its type is
  the new `suitedir.OptIn`. Additive. An app that mirrors orgs has to store it to use it.
- Root (minor): `kt.SafetyNumber`, `Safety.VerifyQR` and their browser exports accept the app
  label `kypost`. Additive: the v1 format and every existing number stay the same. A release
  before this one refuses a `kypost` label.
- Root (minor): new `keyring1` package seals and opens the `keyring/1` envelope (HKDF-SHA-256,
  AES-256-GCM) that ky-ui's `keyring.js` writes in browsers, for native clients. It is bound to
  app, organisation, user, purpose and key version. Additive; no existing format changes and no
  migration is required.
- Root (deps): bumps `golang.org/x/crypto` to `v0.62.0` and `golang.org/x/net` to `v0.65.0`, with
  transitive `golang.org/x/sys` `v0.51.0` and `golang.org/x/text` `v0.45.0`. The Go vulnerability
  database lists no fix in these updates. No API or format changes; no migration required.

### [v0.14.0 — 2026-12-11](https://github.com/Busnes-app/ky-primitives/tree/v0.14.0)

Based on `v0.13.1`. Adds ephemeral keyed IP hashing (`iphash`) and IP-privacy logging defaults, the `keyringhandoff` package and cross-language transcript vectors, `kt.SafetyNumber`, `suitedir` storage-pool and per-member send entitlements, and refreshes root dependencies (`golang.org/x/crypto` `v0.60.0`, `golang.org/x/net` `v0.64.0` for `GO-2026-7051`). The nested `offsite` module remains on its separate version stream (`offsite/v0.3.0`).

- Root (minor): new `iphash` package provides an ephemeral 24-hour-rotating in-memory keyed IP
  hasher (`Hash`, `HashBucket` for IPv6 `/64` grouping, `Rotate`, `Close`) with a
  cancellable background timer that rotates and zeroes keys even when idle, returning
  `iph_...` tokens so services never log or persist raw client IPs. `logging` removes
  `RemoteIP`, `UserAgent` and `QName` from the default shared vocabulary (breaking only if
  a caller imported those unused fields; no suite consumer used them) and adds
  `logging.IPHash`. No data migration is required.
- Root (minor): `suitedir.Client.StoragePool` reads the user's org storage pool (KyIdentity
  `GET /api/suite/storage?sub=`) for the shared account-footer meter; `ErrNoPool` is its 404
  (single-tenant or nothing to show). Additive; no migration.
- Root (minor): new `keyringhandoff` package: `ValidatePublicKey` (canonical X-Wing `keyring_pk`
  only), `WithKeyringPK` (authorize URL option), `Binding`, and canonical transcript encoding
  (`MarshalTranscript`, `HandoffTranscript`) with cross-language vectors in
  `keyringhandoff/testdata/vectors.json`. Additive; no migration.
- Root (minor): `suitedir.Org` decodes optional per-member send entitlements from the org feed.
  Both fields stay zero when the producer omits them. No data migration is required.
- Root (minor): `kt.SafetyNumber` adds the shared v1 safety number (`ky-kt/safety-number/v1`) for
  KyMessages, KyNotes and KyDrive, its 60-digit display, its offline QR text and the
  `ktSafetyNumber`/`ktVerifySafetyQR` browser exports. Frozen vectors:
  `kt/testdata/safety-number.json`. Existing fingerprints and formats are unchanged.
- Root (deps): bumps `golang.org/x/net` to `v0.64.0` (fixes `GO-2026-7051`) and
  `golang.org/x/crypto` to `v0.60.0`. No API or format changes; no migration required.

### [v0.13.1 — 2026-11-30](https://github.com/Busnes-app/ky-primitives/tree/v0.13.1)

Based on `v0.13.0`. Adds [`ssoroute`](docs/IDENTITY.md#ssoroute) for email-first browser
sign-in, exact IDNA domain matching, validated local return paths, short-lived redirect
markers, and encoded OIDC login hints. The root module adds `golang.org/x/net`
`v0.63.0` and transitive `golang.org/x/text` `v0.44.0` for this package only.
Existing calls and stored formats do not change. No migration is required;
apps opt in to the helpers.

### [v0.13.0 — 2026-11-29](https://github.com/Busnes-app/ky-primitives/tree/v0.13.0)

Based on v0.12.0. Adds the bulk suite-groups feed client for KyDrive's directory sync.

- Root (minor): `suitedir.Client.GroupChanges` reads one page of KyIdentity's
  bulk suite groups feed (`GET /api/suite/groups?since=|cursor=`, multi-tenant only): every
  org's changed groups as full snapshots with `OrgID` and `Revision`, a position to store
  once the page is applied, and the restore generation. A malformed entry fails the page.
  New `ErrResync`/`ResyncError` for `409 org_resync_required`. Needs a KyIdentity with
  schema version 22; an older one answers `400`. Additive: no existing call changes.

### [v0.11.0 — 2026-11-26](https://github.com/Busnes-app/ky-primitives/tree/v0.11.0)

Based on v0.10.1. Adds post-quantum primitives (`pqtls`, `xwing`, `hybridsig`, and the
`cmd/pqwasm` browser build), the standard-library `s3` object/version wire client,
`suitedir` for KyIdentity's suite directory and multi-tenant feeds, `netallow` for
office-network rate-limit allowlists, recovery split/reassembly and key re-pinning,
sync replay/pending-delivery hardening, and refreshes `golang.org/x/crypto` to `v0.59.0`.
The nested `offsite` module remains on its separate version stream (`offsite/v0.3.0`).

- Root (minor): new `pqtls` package. `HybridOnly` pins a `tls.Config` to TLS 1.3 with
  only X25519MLKEM768 for Ky-to-Ky links; `RequireHybrid` asserts the negotiated group in
  handshake tests. Standard library only; additive, no migration. Default configurations
  are unchanged; see `docs/STRONG-CRYPTO.md`.
- Root (minor): new `xwing` package: X-Wing keypair and HPKE base-mode `Seal`/`Open` (KEM
  0x647A, HKDF-SHA256, AES-256-GCM), wire `0x01 ‖ enc ‖ ct`, caller label required in `info`.
  Shared vectors in `xwing/testdata`; `cmd/pqwasm` builds it for browsers. Standard library
  only; `recoverykey` and capsules unchanged. Additive, no migration; see `docs/XWING.md`.
- Root (minor): new `hybridsig` package (Go 1.27): ML-DSA-65 + Ed25519 signatures, both must
  verify, over SHA-256(label ‖ 0x00 ‖ msg), lifted from kyguard. Alg-tagged key, signature and
  key-ID encodings; Ky-internal, not an X.509/JOSE composite. Shared vectors in
  `hybridsig/testdata`; `cmd/pqwasm` builds it for browsers. Standard library only; additive.
- Root (minor): `s3.PutIfMatch` adds signed conditional replacement with a strong opaque
  quoted ETag and typed `ErrPrecondition` on HTTP 412; `Object.ETag` exposes provider
  metadata. No retries/fallback, dependency or migration. Product erasure protocols and
  provider conditional-write qualification remain required; see `docs/S3.md`.
- Root (minor): `s3.PutIfAbsent` adds signed create-exclusive PUT with typed
  `ErrAlreadyExists` on HTTP 412. `Object.LastModified` exposes GET/HEAD/list provider
  timestamps; zero means unknown age. Providers need atomic-write/metadata qualification;
  products retain store-ID/orphan policy. Additive API with no dependency or migration.
- Root (minor): `s3` adds shared streaming HTTPS PUT/GET/HEAD/DELETE, paginated object and
  version/marker listings and resumable exact-key/namespace erasure. Standard library only;
  no root or offsite dependency change. Products retain sealing/cache/quota and provider
  replica/retention policy. Additive API, no migration, no automatic pruning; see `docs/S3.md`.
- Root (minor): `suitedir.Client.ReportStorage` posts bounded usage/grant requests to
  KyIdentity, validating the whole answer and refusing redirects. Products retain reporting
  persistence and admission. Additive API; no migration or new dependency.
- Root (minor): `suitedir.Client.Erased` reads a multi-tenant KyIdentity’s erased-subject
  feed in bounded pages. It returns the last validated revision and preserves the original
  checkpoint on error. Additive API, with no migration required.
- Root (minor): home regions for multi-region suite apps (KyIdentity tenancy design, "Home
  region"). `suitedir.Org.HomeRegion` (`home_region`, a slug matching
  `^[a-z][a-z0-9-]{1,31}$`, never changing; `""` from an older KyIdentity, and a malformed one
  fails `Orgs`). `suitedir.Peer.Regions` maps regions to origins for a peer served per region,
  and `Peer.URLFor(region)` picks the org's origin, or reports none: it never falls back to
  `URL` for a regioned peer. A malformed or empty `regions` fails `Peer`. Additive.
- Root (minor): `suitedir.OrgGroups(ctx, org)` lists one organisation's suite groups on a
  multi-tenant KyIdentity (`GET /api/suite/groups?org_id=`), validated as `Groups`. An empty
  org is refused without a request; an org KyIdentity does not list answers 404, returned as
  an ordinary status error. `Groups` is unchanged.
- Root (minor): `suitedir.Orgs` calls a multi-tenant KyIdentity's `GET /api/suite/orgs`:
  `Org{ID, Status, Revision, Enabled, Quotas}` changed after a revision, following pages,
  with the revision to pass next time. Any malformed entry fails the call. A single-tenant
  or older KyIdentity answers 404, returned as an ordinary status error.
- Root (minor): `suitedir.Groups` calls KyIdentity's `GET /api/suite/groups`: the suite
  groups for the calling app, `Group{ID, Name, Slug, State, Members}` with `GroupActive`
  or `GroupArchived`. Same transport rules as `Apps`; bodies to 8 MiB. Needs a KyIdentity
  that serves the route; an older one answers 404, returned as an ordinary status error.
- Root (minor): `suitedir.People` (search by name, username or email prefix) and
  `suitedir.Resolve` (exact addresses) call KyIdentity's `GET /api/suite/people` with the
  same transport rules as `Apps`. New type `Person{Sub, Name, Email}`. Needs a KyIdentity
  that serves the route; an older one answers 404, returned as an ordinary status error.
- Root (minor): new `suitedir` package, the client for KyIdentity's suite directory
  (`/api/suite/apps`, `/api/suite/peer`). Additive; no migration.
- Root (minor): new `netallow` package. `Parse` reads an admin-configured comma-separated
  list of CIDR ranges or addresses exempt from a product's per-IP rate limits and refuses
  invalid entries, ranges broader than /16 (IPv4) or /48 (IPv6), loopback, zones and
  IPv4-mapped IPv6 ranges; `Exempt` matches an already-resolved client address and counts
  the match. An empty list matches nothing. No existing package changed.
- Root: `syncauth.Middleware` returns retryable 503 with `Retry-After: 1` while
  another authenticated delivery of that ID is running in the same middleware
  instance. Successful completed duplicates retain 200; failed/panicking handlers
  still release Forgetter guards. No replay-store interface changed and no
  cross-process or restart pending-state guarantee is added.
- Root: `syncauth.Verify` binds the built-in memory replay guard to its clock and
  full acceptance window. Timestamp validation, expiry and reservation are atomic;
  inclusive expiry and live IDs survive shorter guard windows and full-capacity
  reclamation. Custom/wrapped guards still own their clock/window contract.
- Root (minor): `recoveryclient.SplitFile` splits a file larger than one capsule member
  (64 MiB), such as a large SQLite snapshot, into ordered parts `<path>.000-of-NNN` for the
  payload, and `Restore` and `Drill` reassemble them before the product or its checks see
  the directory (new `ErrSplitParts` for parts that do not add up). A capsule without parts
  restores as before; a single `<path>.000-of-001` is left alone. The names match
  kydrive-server's own parts, whose `JoinDatabase` then finds nothing left to do; parts
  are removed last first, so an interrupted cleanup is still one it can finish.
  Upgrade impact for kydrive-server: a capsule with missing or renumbered parts now fails
  inside `Restore` with `recoveryclient.ErrSplitParts` instead of later with its own
  `ErrDatabaseParts`, and in a drill as the library's "Reassemble" check; the bad set is
  not joined either way, but its restore test for that case needs the new error. KyNotes-server's `.000` names are not touched.
- Root: `recoveryclient.Client.Deposit` ends after five minutes in which no bytes of the
  container were read (waiting for KyRecovery's answer included) or 24 hours, instead of
  15 minutes for the whole upload, so a large capsule on a slow uplink completes; expiry
  matches `context.DeadlineExceeded`. KyRecovery-server needs its matching per-chunk
  deadline for this to help past 15 minutes.
- Root: `recoveryclient.NextRun` treats a last-attempt stamp in the future (a clock that
  ran ahead and was corrected) as due now, instead of stopping backups until that date.
- Root: `capsule.Open` refuses a GNU sparse tar member. The tar reader fills a sparse
  file's holes after the expansion budget has counted the stream, so a few KiB could
  expand to 64 MiB per member at restore. `Seal` never writes one.
- Root: `recoveryclient.Run` returns a failed read of the pairing rows, after still
  writing the local copy, instead of treating it as "unpaired" and reporting a
  local-only run as success. The dialer also refuses the NAT64 local-use prefix
  `64:ff9b:1::/48`.
- Root: `scim.Client.FindUser` answers `ErrNotFound` only for a list whose
  `totalResults` is 0. A body without users and without that count, or one reporting
  fewer matches than it carries, is `ErrMalformedResponse`. An empty value is refused
  before any request. A refused redirect no longer puts the filter in the error text.
- Root: `scim.Client.CreateUser` and `ReplaceUser` always send `roles`, as `[]` when the
  user has none, so a replace revokes a last role at a server that keeps omitted
  attributes. `scim.User` documents that an absent `active` decodes as false.
- Root (minor): `syncauth.Middleware` answers a replayed event ID with 200
  `{"status":"duplicate_event"}` instead of 401 `invalid_signature`, and, when the
  `Replay` implements the new `syncauth.Forgetter` (the `NewMemoryReplay` guard does),
  forgets the ID when the handler answers non-2xx or panics, so the sender's retry runs
  again. Callers of `Verify` are unaffected; they can now `Forget` an ID themselves
  instead of copying the guard. Senders that treated a 401 on retry as final should
  treat 200 `duplicate_event` as delivered.
- Root (minor): `auditchain.Chain.Append` and `auditchain.Replay` refuse a field that is
  not valid UTF-8 with the new `ErrInvalidUTF8` and store nothing; such a record failed
  its own digest after a JSON round trip. Pass request-derived text through
  `logging.AuditFields`. A bulk `Replay` of a legacy log holding invalid UTF-8 now fails
  and names the tuple.
- Root: `capsule.Seal` refuses a file path that is not valid UTF-8; such a capsule
  sealed fine and then failed every `Open`. `password.Verify` refuses a stored hash longer than
  3 KiB before splitting or quoting it.
- Root: `oidcverify` runs the shared JWKS fetch detached from the request that
  triggered it, so a client that hangs up can no longer make every verification
  fail with `ErrUnknownKey` for `MinRefresh`. Every caller waiting on the fetch,
  including one that arrives while it is in flight, still stops at its own
  deadline; an `HTTPClient` without a timeout is capped at 30 seconds.
- Root: `recoveryclient.WriteLocalCopy` never prunes the copy it just wrote, even
  when older copies carry later modification times, nor a copy at least as new as its
  own that a racing run wrote, so two runs with `keep=1` can no longer delete each
  other's copies and leave none. The KyRecovery client tries
  every allowed address instead of only the first.
- Root: `recoveryclient.RepinRecoveryKey` moves a product to a new recovery key after
  KyRecovery rotation, when the operator confirms the full pinned and new key IDs and the
  product's audit recorder succeeds. `StoreRecoveryKey` now refuses a different key with
  `*PinnedError` (code `recovery_key_pinned`, both key IDs); it still satisfies
  `errors.Is(err, fs.ErrExist)`, so existing callers keep working. Products adopt by adding
  an admin, step-up-gated "Move to a new recovery key" action that calls it.
- Root: document the supported strong-key/TLS process configuration (`docs/STRONG-CRYPTO.md`)
  and run the race suite in that mode (`GODEBUG=fips140=on`). A real-handshake regression
  checks certificate-chain key floors while preserving ordinary trust/hostname checks.
  The library does not change an embedding application's runtime environment: operators
  enable the documented profile and verify each product's extra integrations. The nested
  `offsite` module runs the same profile on its own version stream.
- Root: Shamir splitting now samples every polynomial coefficient uniformly,
  including zero, instead of conditioning the leading coefficient to be nonzero.
  This restores the intended share distribution without changing `ky2` encoding
  or the ability to combine existing shares. [Source change](https://github.com/Busnes-app/ky-primitives/commit/ad09877).
- Root: `totp.Code` and `totp.Validate` refuse decoded secrets below 16 bytes
  (RFC 4226's minimum). Generated secrets are unchanged at 20 bytes. Callers must
  keep weak legacy records and have users re-enrol rather than rewrite them.
- Root: refresh `golang.org/x/crypto` from `v0.58.0` to `v0.59.0` (and indirect
  `golang.org/x/sys` from `v0.49.0` to `v0.50.0`), retaining the root module's dependency
  budget.
- Repository/docs/CI: split package guides into `docs/`, add REUSE 3.3 licensing metadata
  (`REUSE.toml`, `LICENSES/`), contributor/security documentation, pinned CI actions,
  committed-binary guard, live assurance badges and the suite PQC migration plan.

Upgrade impact: existing `kycap/3` containers, `ky2` Shamir shares, retained recovery keys
and stored credentials keep their formats. `go.mod` continues to require Go 1.26.6;
`hybridsig` (and its `cmd/pqwasm` entrypoints) requires Go 1.27 (`crypto/mldsa`). Before
upgrading consumers, review the tightened boundary rules: `totp` rejects secrets under 16
bytes (preserve weak legacy rows and require user re-enrolment), `StoreRecoveryKey` returns
`*PinnedError` on key mismatch (still matching `fs.ErrExist`; rotate via
`RepinRecoveryKey`), `recoveryclient.Restore`/`Drill` reassemble `<path>.000-of-NNN` parts
and report `ErrSplitParts` on broken sets, `recoveryclient.Run` surfaces pairing-store read
errors and refuses `64:ff9b:1::/48`, `capsule` rejects non-UTF-8 paths and GNU sparse tar
members, `password.Verify` rejects hashes over 3 KiB, `auditchain` rejects non-UTF-8 fields
with `ErrInvalidUTF8`, `syncauth.Middleware` answers completed duplicates with 200
`duplicate_event` and in-flight duplicates with 503 `Retry-After: 1`, and `scim.FindUser`
requires `totalResults == 0` for `ErrNotFound` while `CreateUser`/`ReplaceUser` always send
`roles`. No known vulnerability IDs are claimed fixed by this release; run `govulncheck ./...`
as part of consumer adoption. Updating the root module does not select a new `offsite`
module version.

### [v0.10.1 — 2026-10-23](https://github.com/Busnes-app/ky-primitives/tree/v0.10.1)

Capsule sealing now counts tar headers, padding, the member list and trailer in
the expanded-size budget. It refuses oversized payloads before producing a capsule
that `Open` would reject. Installer setup exposes bounded, secret-free refusal
reasons so an operator can diagnose a rejected request. Release verification,
licensing and assurance documentation were added; Go dependencies were refreshed.

Upgrade impact: callers must handle the existing size-limit error for payloads
near the expanded limit, including many small files. Already valid `kycap/3`
containers retain their format. This tag requires Go 1.26.6. Offsite transport fixes
at the same repository revision have their own module versions below.

### [v0.10.0 — 2026-10-11](https://github.com/Busnes-app/ky-primitives/tree/v0.10.0)

Adds `applysetup`: shared installer bundle parsing, capabilities, protected credential
file references, private Unix-socket transport and opt-in Linux metadata staging.
Products still implement validation of their extended envelope, account/configuration
mutations and activation. Keyfile loading refuses FIFOs; recovery-key loading refuses
invalid retained threshold/share topology rather than repairing it. Dependencies
and CI toolchains were refreshed.

Upgrade impact: product adapters must validate their own inputs before invoking
setup operations. Staging reports metadata preparation, not a completed installation.
An installation with a FIFO key path or corrupt recovery topology now fails closed;
repair from a verified backup or the documented product procedure, not a new random
key. Go 1.26.6 is required. Capsule/share wire formats remain `kycap/3` and `ky2`.

### [v0.9.0 — 2026-09-26](https://github.com/Busnes-app/ky-primitives/tree/v0.9.0)

Adds the `health` package and the `ky.health/1` readiness contract: bounded dependency
checks, reason codes, panic/hung-check containment and an HTTP handler with a shared
five-second result cache and bounded diagnostic logging.

Upgrade impact: products opt into the handler and supply their own dependency checks.
Wire clients should use the documented health contract rather than parse log text.
Existing capsule, account and audit data need no format migration.

### [v0.8.0 — 2026-09-16](https://github.com/Busnes-app/ky-primitives/tree/v0.8.0)

Moves the module namespace to `github.com/Busnes-app/ky-primitives` after the
organization rename.

Upgrade impact: update Go import paths and the module requirement together, then
tidy and test each consumer. This is a module-identity change, not a rewrite of
stored capsules, custodian cards or audit records. Use the current repository
coordinates in the verification guide.

### [v0.7.0 — 2026-09-14](https://github.com/Busnes-app/ky-primitives/tree/v0.7.0)

Adds verification of OIDC back-channel logout tokens, with logout-specific claims
and validation kept separate from ordinary authentication tokens.

Upgrade impact: a receiving product must still persist replay prevention and revoke
the correct local sessions. Verifying a logout token alone does not implement
offboarding. Existing authentication-token verification remains a separate API.

### [v0.6.0 — 2026-09-05](https://github.com/Busnes-app/ky-primitives/tree/v0.6.0)

Adds the standard-library SCIM 2.0 client and user wire model for provisioning.
The client bounds Retry-After, verifies user-search results, redacts bearer tokens
from errors and refuses unexpected response statuses.

Upgrade impact: consumers opt into the new client and retain their own provisioning
policy, retries and account/role mapping. No existing backup or audit format changes.

### [v0.5.2 — 2026-09-05](https://github.com/Busnes-app/ky-primitives/tree/v0.5.2)

Recovery requests distinguish private-destination refusals, allowing products to
explain a network-policy failure separately from a generic remote failure. The sync
signature tamper test was corrected to always mutate the signature.

Upgrade impact: handle the private-destination error with an explicit operator
explanation; do not silently disable HTTPS or destination protection. No container
or share migration is needed.

### [v0.5.1 — 2026-09-05](https://github.com/Busnes-app/ky-primitives/tree/v0.5.1)

Restore-drill callbacks receive the authenticated opened manifest. Recovery pairing
refuses whitespace-only tokens, audit notes were clarified, and `LocalPrefix` is
exported for product-controlled local-copy migrations. The separate offsite module
was introduced at a nearby repository revision.

Upgrade impact: adapt drill callback signatures and validate any product-specific
recipe fields before using them. A passing throwaway-key drill does not demonstrate
custodian-card availability. Importing the root module does not add offsite transport
dependencies.

### [v0.5.0 — 2026-09-04](https://github.com/Busnes-app/ky-primitives/tree/v0.5.0)

Adds `recoveryclient` for pairing, write-once key pinning, sealing, local copies,
scheduled deposits, receipts, restore and drills. Adds `syncauth` for the shared
directory-event signature and `oidcverify` for RS256/JWKS token validation. OIDC
issuer/key discovery requires HTTPS and refuses redirects; local-copy app-name
escaping and retained interval validation are bounded.

Upgrade impact: use product adapters for payload collection, settings, audit and
administrative UI. Send a stable service name when pairing and retain the suite
key pin and deposit receipt. Products must supply durable replay protection and
session revocation for directory events; the helpers do not own their stores.

### [v0.4.1 — 2026-09-03](https://github.com/Busnes-app/ky-primitives/tree/v0.4.1)

Exports capsule file, expanded-payload and container size limits so callers can
validate and explain the same limits enforced by the library.

Upgrade impact: replace duplicated limit values with exported constants where
appropriate. There is no capsule/share format migration in this patch.

### [v0.4.0 — 2026-09-03](https://github.com/Busnes-app/ky-primitives/tree/v0.4.0)

Introduces `kycap/3` and the suite `recoverykey` package. Products seal to the suite's
X-Wing public key through HPKE/HKDF-SHA256/AES-256-GCM instead of receiving a new raw
decryption key for each backup. Custodians split/recombine the recovery seed; the
manifest binds the recovery key ID and encapsulation. Zero-value keys are refused.
Adds `keyfile.Store` and the shared structured logging package.

Upgrade impact: this changes the sealing/opening API and retires `kycap/2` reading.
Run the suite ceremony and wire public-key pinning; products must never retain a
custodian share/private seed. Do not expect this release to restore old-format
containers: retain and test the appropriate prior recovery path before upgrading
any installation that has them. A successful open proves integrity to the key,
not the sender's identity or backup freshness. The ceremony host's memory cannot
be reliably erased by Go; follow the ephemeral-host procedure in [docs/CAPSULE.md](docs/CAPSULE.md#recoverykey).

### [v0.3.0 — 2026-09-03](https://github.com/Busnes-app/ky-primitives/tree/v0.3.0)

Moves per-file names, sizes and SHA-256 digests from the plaintext manifest into
the encrypted payload, preventing those fields from acting as offline content
confirmation oracles. Marks v0.2.0 retracted in Go module metadata.

Upgrade impact: stop selecting v0.2.0. A new library cannot remove information from
old exported capsules; generate replacement backups with a supported version and
handle old copies under the product's retention policy. This is the transitional
`kycap/2` release; v0.4.0 subsequently replaces its raw-key API with `kycap/3`.

### [v0.2.0 — 2026-09-02 — retracted](https://github.com/Busnes-app/ky-primitives/tree/v0.2.0)

Adds derivation, TOTP, recovery-code and keyfile helpers, bounded password/derivation
work, streaming audit verification/replay and anchored persistence callbacks.
Capsules use `kycap/2`, authenticate the manifest and expose authenticated versus
unverified manifest types. Shamir cards move to self-describing `ky2` shares with
threshold, split-set identity and a transcription check.

Upgrade impact: capsule, audit and share APIs change from v0.1.0, and older
capsule/share readers are retired. **Do not deploy this version:** its cleartext
per-file manifest leaks names, sizes and digests. v0.3.0 retracts it and removes
that exposure; use a current supported version and its migration guidance.

### [v0.1.0 — 2026-09-02](https://github.com/Busnes-app/ky-primitives/tree/v0.1.0)

Initial library release: common backup container handling, Shamir splitting,
tamper-evident audit chains and Argon2id password hashing. Password work uses
bounded parameters and admission control; capsule extraction validates paths,
member types, permissions and size limits.

Upgrade impact: this is the original API, with legacy capsule and share formats
superseded by later releases. Integrators should start with the current API rather
than adopt the old examples or assume later versions read every earlier format.

## Offsite module

The versions below apply to `github.com/Busnes-app/ky-primitives/offsite` only.
Updating the root module does not select a new offsite version automatically.

### [offsite/v0.3.0 — 2026-11-17](https://github.com/Busnes-app/ky-primitives/tree/offsite/v0.3.0)

Based on offsite/v0.2.2. This version changes the default for an unset
`Config.Timeout` from a fixed five-minute whole-transfer limit to the idle/total
budget described below, and refreshes the AWS SDK/Smithy, cloudsoda/go-smb2,
Kerberos support and x/crypto dependencies. The root module's unreleased additions
remain on its separate version stream.

- Offsite: refresh compatible AWS/SMB support dependencies and x/crypto, retaining the current module streams. Consumers rebuild; no capsule, credential or stored-data migration is required.

- Offsite: an SFTP `Secret` that contains `-----BEGIN ` is always treated as a private
  key, so a key pasted without its END line fails to parse instead of being sent to the
  server as a password.
- Offsite: an unset `Config.Timeout` means five minutes without progress and 24 hours at
  most, instead of five minutes for the whole transfer, so large objects on slow links
  complete. SFTP and SMB move at most 1 MiB per read so progress stays visible, and an
  expired budget reports `context.DeadlineExceeded`. An explicit `Timeout` keeps its
  meaning.

- Offsite: SFTP and SMB `Test` stage and rename like `Put`, so a server that cannot
  publish fails the test. Empty S3 uploads send `Content-Length: 0` instead of a
  chunked body.
- Offsite: S3 requests use the AWS SDK SigV4 signer rather than the local signer.
  The SDK's own path escaping is off, so object paths are signed exactly as the local
  signer signed them, characters such as `+`, `=` and `:` included. The target API is unchanged; operators
  should verify their S3-compatible endpoint during adoption.
  [Source change](https://github.com/Busnes-app/ky-primitives/commit/f39c65a).
- Offsite: SFTP refuses SHA-1 key exchange and signatures, DSA, HMAC-SHA1-96 and
  RSA keys below 2048 bits, with no legacy fallback; a matching host pin does not
  waive key strength. Replace weak server/client keys or old SSH servers before
  adopting, then re-verify and re-pin the host fingerprint.

Upgrade impact: update the nested module explicitly and rebuild consumers. Existing
objects, recovery containers and retained credentials keep their formats. Before
upgrading an SFTP destination, replace keys below 2048-bit RSA or peers limited to
retired algorithms, then verify its fingerprint; a matching pin does not waive the
policy. Validate S3-compatible endpoints with the SDK signer and exercise write/rename
permissions on SFTP/SMB. An unset timeout now uses the documented idle/total budget;
set `Config.Timeout` explicitly when a fixed whole-transfer limit is required.
SMB remains outside the strong-cryptography profile. This is not a claim that a
specific vulnerability was fixed: govulncheck reports no reachable vulnerabilities;
the existing GO-2026-5932 exception concerns unused deprecated dependency code.

### [offsite/v0.2.2 — 2026-10-23](https://github.com/Busnes-app/ky-primitives/tree/offsite/v0.2.2)

SMB endpoint parsing now rejects ambiguous brackets, empty hosts and invalid,
empty or out-of-range ports while retaining bare/bracketed IPv6 and the default
port 445. The scanner configuration documents why GO-2026-5932, concerning unused
deprecated OpenPGP code, is not reachable in this module.

Upgrade impact: correct malformed stored SMB endpoints that previously passed
parsing but could not be dialed consistently. Valid endpoints and opaque object
formats are unchanged; the scanner exception is not a fix to an imported package.

### [offsite/v0.2.1 — 2026-10-23](https://github.com/Busnes-app/ky-primitives/tree/offsite/v0.2.1)

Moves SMB to the maintained cloudsoda/go-smb2 fork to address the upstream
[GO-2026-5051 advisory](https://pkg.go.dev/vuln/GO-2026-5051), and refreshes SSH-related
dependencies. The public target interface stays the same.

Upgrade impact: update the nested module explicitly, tidy its new transitive
dependencies and verify the selected SMB server. Message signing and the documented
unsigned-guest/NTLM compatibility limitations still apply; this is not a claim that
every SMB mode is secure for untrusted networks.

### [offsite/v0.2.0 — 2026-09-16](https://github.com/Busnes-app/ky-primitives/tree/offsite/v0.2.0)

Moves the nested module namespace to `github.com/Busnes-app/ky-primitives/offsite`.

Upgrade impact: change its Go module requirement/import paths together. Object
names, credentials and transport behavior do not change merely because of the
organization rename. The independently versioned root module moves in v0.8.0.

### [offsite/v0.1.0 — 2026-09-05](https://github.com/Busnes-app/ky-primitives/tree/offsite/v0.1.0)

Initial separately versioned transport module: one opaque-object target interface
for local files, S3, pinned SFTP and SMB. Paths are confined; local writes use
owner-only staging/rename. SMB names use a constrained canonical grammar and
existing destinations are refused instead of deleting a prior replica.

Upgrade impact: products own sealed credentials, scheduling, logging and payload
confidentiality. Use immutable SMB object names and verify SFTP host fingerprints
out of band. Read the [transport limitations](offsite/README.md#smb-limitation)
before selecting a destination.
