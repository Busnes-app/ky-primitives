# Key-transparency verification

`kt` verifies opaque proof bundles relayed by an app server. It does not run a
log, fetch from app routes, or persist trust state. The map and RFC 6962 helpers
work with Go 1.26; the complete verifier requires Go 1.27 for `hybridsig`.

1. Construct `NewVerifier` with the cell's **bundled** `TrustRoot`. The log,
   staff and independent keys do not come from the app response. Choose the
   cell from trusted app configuration.
2. Call `VerifyView` with the response's `ViewProof` and the newest head saved
   for this tenant/cell under the same pinned log keys. Use `FirstSight` for a
   batch containing any previously unseen key. `NewWrap` is only for existing
   pins. Pass the client's current time, never server time. An error blocks
   new keys/wraps. A same-size fork returns `ErrFork`; an invalid proof alone
   isn't fork evidence.
3. Call `view.Prove(tenant, user, proof)` or `view.ProveBatch(tenant, users,
   proofs)` (max 100, in request order). No network access is needed, so the
   app can relay the response through its authenticated same-origin route.
   The result contains the logged master version and the existing KyMessages
   fingerprint. A nil leaf is authenticated absence, not permission to wrap.
4. Compare the result with the app's actual key and version, and preserve the
   app's existing signature checks, key-change approval and local version and
   predecessor chain. If the app needs PQ capability, require the logged
   `DeviceDigest` and match it to the signed device list before checking its
   X-Wing keys; no digest means no attestation. Persist heads monotonically
   in local storage, including when requests race. The library cannot enforce
   pin persistence, UI decisions or the app's signed device-list rules.

For other statement kinds, `VerifyStatement` binds the exact bytes and version
but does **not** select a signer. Call `Statement.Verify` with the appropriate
key and `VerifyPrevious` with the previous pinned key when accepting a rotation.
`StatementBody.SigningBytes` defines the v1 signing serialization. The leaf
hash commits to the complete canonical JSON statement including its signatures.

The browser build exports `pqwasm.ktProveBatch(trust, query, reply)` with each
argument a `Uint8Array` of JSON. `trust` is the bundled `TrustRoot`; `query` is
local `{tenant, users, previous?, new_wrap?}`; `reply` is the app's `{view,
proofs}`. It returns bytes for `{head, leaves}` or an `{error}` object. The
low-level `ktVerifyMapProof` export takes `{root, label, proof}` and returns
JSON bytes for the leaf or `null`. Supply an already authenticated root.

## Shared source and vectors

`internal/` snapshots the standard-library code from `Busnes-app/ky-transparency`,
with the epoch log's local import path adjusted. This preserves the root Go
module's dependency budget; it is not a second implementation of the algorithms.
The map, epoch log, policy and byte-identical v1 `testdata/vectors.json` are from
[`1eec744`](https://github.com/Busnes-app/ky-transparency/commit/1eec744bc8a85f315c6133a5a108ae6976efc751).
The checkpoint codec is from
[`5254198`](https://github.com/Busnes-app/ky-transparency/commit/52541985cb80b814ea800b92a8c3f300737e5e8a).
Keep copied sources in sync when fixing a shared verifier. A wire-format change
requires a new version, not a replacement vector.
