# ky-primitives

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15936/badge)](https://www.bestpractices.dev/projects/15936)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Busnes-app/ky-primitives/badge)](https://scorecard.dev/viewer/?uri=github.com/Busnes-app/ky-primitives)

Shared security primitives for the Busnes.app suite.

The `offsite/` directory is a separately versioned nested module. Its transport
dependencies are not requirements of this root module.

- [Contributing](CONTRIBUTING.md) — how to propose a change and what it must pass.
- [Verifying releases](docs/VERIFYING-RELEASES.md) — check a module version against this repository and the Go checksum database.
- [Release notes](CHANGELOG.md) — changes and upgrade impact for every root/offsite module tag.
- [Assurance case](docs/ASSURANCE-CASE.md) — threat model, trust boundaries, and why the security requirements are met.
- [Strong-cryptography configuration](docs/STRONG-CRYPTO.md) — required source/key sizes, verified TLS peer policy and excluded compatibility destinations.

The root module is standard-library-only except for `password` (Argon2 from
`golang.org/x/crypto`, with `golang.org/x/sys`) and `ssoroute`
(`golang.org/x/net/idna`, with `golang.org/x/text` transitive; owner approval,
2026-11-30). `TestModuleDependenciesAreAllowlisted` checks the module budget;
`TestPackageDependencyBoundaries` enforces where packages can be imported.
Consumers of unrelated packages inherit the module requirements but do not
compile these dependencies.

A primitive belongs here when the suite's copies of it disagree in a way that silently
corrupts or loses recovery data. Duplicated HTTP, session and header code across the suite
is real security debt, but it is per-product configuration rather than a durable format, so
it is fixed in place rather than moved here.

## Packages

Each package's contract, the flaws it replaced and the tests that pin it are in the linked page.

| Package | What it is |
| --- | --- |
| [`capsule`](docs/CAPSULE.md#capsule) | Reads and writes the suite's encrypted backup container. |
| [`recoverykey`](docs/CAPSULE.md#recoverykey) | The suite's recovery keypair; its private key exists only while it is split into shares or combined for a restore. |
| [`xwing`](docs/XWING.md#xwing) | Seals a message to an X-Wing (ML-KEM-768 + X25519) public key with HPKE, and opens it; also built for browsers as `cmd/pqwasm`. |
| [`shamir`](docs/RECOVERY.md#shamir) | Splits a secret into custodian shares and reconstructs it. |
| [`recoverycode`](docs/RECOVERY.md#recoverycode) | One-time codes that bypass every other factor, so their strength is the account's strength. |
| [`recoveryclient`](docs/RECOVERY.md#recoveryclient) | The product side of the suite's backup contract with KyRecovery. |
| [`auditchain`](docs/AUDIT-AND-LOGGING.md#auditchain) | Builds and verifies a tamper-evident hash chain over audit records. |
| [`iphash`](iphash/iphash.go) | Ephemeral 24-hour-rotating in-memory keyed IP hasher (`iph_...`) for correlation without logging raw client IPs. |
| [`logging`](docs/AUDIT-AND-LOGGING.md#logging) | Emits JSON lines on stderr. |
| [`health`](docs/AUDIT-AND-LOGGING.md#health) | Serves `/healthz` in the suite's one shape, `ky.health/1`, which kyPulse reads. |
| [`password`](docs/CREDENTIALS.md#password) | Hashes and verifies passwords with Argon2id. |
| [`totp`](docs/CREDENTIALS.md#totp) | RFC 6238 one-time passwords. |
| [`keyfile`](docs/CREDENTIALS.md#keyfile) | Loads a long-lived secret from disk, creating it on first use. |
| [`derive`](docs/CREDENTIALS.md#derive) | The login secret a client sends in place of a password: PBKDF2-SHA256 stretched, then HKDF-SHA256 expanded. |
| [`syncauth`](docs/IDENTITY.md#syncauth) | One definition of how KySignOn signs a directory-sync event and how a product verifies it. |
| [`oidcverify`](docs/IDENTITY.md#oidcverify) | Verifies ML-DSA-65 (RFC 9964 AKP JWK) and RS256 tokens KySignOn issues against its JWKS, plus shared AKP+RSA JWKS strength enforcement, on the standard library. |
| [`ssoroute`](docs/IDENTITY.md#ssoroute) | Browser sign-in routing by domain, same-origin return paths, automatic-redirect loop protection, and OIDC login hints. |
| [`keyringhandoff`](docs/IDENTITY.md#keyringhandoff) | Validates the browser's X-Wing `keyring_pk`, adds it to the authorize URL, and defines the single-use sign-in binding for KyIdentity's keyring handoff. |
| [`keyring1`](docs/IDENTITY.md#keyring1) | Seals and opens the `keyring/1` envelope: an app secret wrapped under the user's KyIdentity keyring subkey, as ky-ui's `keyring.js` does in the browser. |
| [`scim`](docs/IDENTITY.md#scim) | The SCIM 2.0 client KySignOn provisions accounts with, and the RFC 7643 User type it shares with a server. |
| [`suitedir`](docs/IDENTITY.md#suitedir) | Asks KyIdentity which suite apps a user may open, which organisation people the calling app can offer, its suite groups (per org or changed across orgs), a paired app's URL and shared syncauth secret, and a multi-tenant install's organisations and erased subjects. |
| [`s3`](docs/S3.md) | Shared signed HTTPS object/version client; products own storage policy. |
| [`pqtls`](docs/STRONG-CRYPTO.md#hybrid-post-quantum-tls-key-exchange-pqtls) | Pins Ky-to-Ky TLS links to the hybrid X25519MLKEM768 key exchange and proves it in handshake tests. |
| [`netallow`](docs/NETWORK.md#netallow) | The office-network allowlist that exempts requests from per-IP rate limits. |
| [`applysetup`](docs/INSTALLER-SETUP.md#applysetup) | Container-local installer bundle decoding, refusals, and staged preparation. |
| [`addresskey`](docs/ADDRESSKEY.md#addresskey) | Calculates the OpenPGP keys of a mail address, v4 and post-quantum v6, from one 32-byte secret (Go 1.27). |
| [`hybridsig`](docs/HYBRIDSIG.md#hybridsig) | ML-DSA-65 + Ed25519 signatures, both required, in a Ky-internal format (Go 1.27); also built for browsers as `cmd/pqwasm`. |
| [`kt`](kt/README.md) | Verify a witnessed key-transparency checkpoint, continuity, and map inclusion or absence. The KyMessages verifier also builds for browsers with Go 1.27. Shared app safety numbers. |

## offsite nested module

One client for copying opaque data to S3-compatible storage, pinned SFTP,
signed SMB 2/3, or a local directory. It is a nested module so products that
only use the root primitives do not inherit the SFTP and SMB dependency trees.

```go
target, err := offsite.Parse(offsite.Config{
	URL: "sftp://backup@vault.example/copies",
	Secret: privateKey,
	HostKey: "SHA256:...",
})
err = target.Put(ctx, "attachments/object-id", body, size)
```

See [`offsite/README.md`](offsite/README.md) for URL forms and the security
contract. Release tags are namespaced for the nested module: `offsite/v0.1.0`.
Consumers install that release with
`go get github.com/Busnes-app/ky-primitives/offsite@v0.1.0`.

## Contributing

Nothing in this repository builds its consumers. Instead, consumer repositories run
`.github/workflows/ky-primitives-compat.yml` to build and test against this module's
default branch rather than their pinned version. It runs on a daily schedule and on
`workflow_dispatch`, not on pull requests — in either repository.

It lives in each consumer rather than here because the dependency only points one way
without a credential. A consumer, public or private, can read this repository anonymously;
reaching a private consumer from here needed an organisation token, which is why the job
that used to do it never ran.

**The cost is immediacy.** A change that breaks a consumer will not fail your pull request.
It will fail in that consumer's scheduled run, up to a day later, in a repository you may not
watch, and the person who sees it red will be someone whose own work is unrelated. If you are
making a change you expect to break a consumer, do not wait for the schedule: open the
consumer's PR alongside yours and run its compatibility workflow by hand from the Actions tab
once this change is on `master`.

Suite repositories that adopt `ky-primitives` without a compatibility workflow yet can copy
`.github/workflows/ky-primitives-compat.yml` from an existing consumer with the cron minute
changed.

## License

ky-primitives is released under the [MIT License](LICENSE.txt).

[![OctoCounts](https://api.octocounts.com/badge/Busnes-app/ky-primitives/branch/master)](https://octocounts.com/github/Busnes-app/ky-primitives/tree/master)

## Documentation

- [Backup container and recovery key](docs/CAPSULE.md) — the `kycap/3` encrypted backup container and the suite recovery keypair. <a id="capsule"></a><a id="extraction-hardening"></a><a id="fixtures"></a><a id="recoverykey"></a>
- [Recovery shares, codes and client](docs/RECOVERY.md) — custodian shares, one-time recovery codes and the product side of the KyRecovery contract. <a id="shamir"></a><a id="recoverycode"></a><a id="recoveryclient"></a>
- [Audit chain, logging and health](docs/AUDIT-AND-LOGGING.md) — the tamper-evident audit chain, JSON logging and the `/healthz` shape. <a id="auditchain"></a><a id="logging"></a><a id="health"></a>
- [Passwords, TOTP, key files and derivation](docs/CREDENTIALS.md) — Argon2id password hashing, TOTP, key-file loading and client-side login-secret derivation. <a id="password"></a><a id="totp"></a><a id="keyfile"></a><a id="derive"></a>
- [Sync signing, OIDC, SCIM and suite directory](docs/IDENTITY.md) — directory-sync signatures, OIDC token verification and back-channel logout, the SCIM client and the suite directory client. <a id="syncauth"></a><a id="oidcverify"></a><a id="back-channel-logout"></a><a id="scim"></a><a id="suitedir"></a>
- [Shared S3 client](docs/S3.md) — signed HTTPS object/version transport; products own storage policy. <a id="s3"></a>
- [Network allowlist](docs/NETWORK.md) — the office CIDR list exempt from per-IP rate limits. <a id="netallow"></a>
- [Container-local installer setup](docs/INSTALLER-SETUP.md) — `applysetup` bundle decoding, refusals and staged preparation. <a id="container-local-installer-setup"></a><a id="applysetup"></a>
- [offsite](offsite/README.md) — the nested module that copies backups to SFTP, S3 or SMB destinations.
- [Logging policy](logging/LOGGING.md) — the JSON log format every Ky product emits.
- [Strong cryptography](docs/STRONG-CRYPTO.md) — the supported key and TLS configuration.
- [Verifying releases](docs/VERIFYING-RELEASES.md) — check a release tag against its source.
- [Assurance case](docs/ASSURANCE-CASE.md) — threat model, trust boundaries, and why the security requirements are met.
- [Contributing](CONTRIBUTING.md) — how to propose a change and what it must pass.
- [Security policy](SECURITY.md) — how to report a vulnerability privately.
- [Release notes](CHANGELOG.md) — what changed in each release, and its upgrade impact.
