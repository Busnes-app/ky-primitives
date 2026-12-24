# Sync signing, OIDC, SCIM and suite directory

[Overview](../README.md) · [Assurance case](ASSURANCE-CASE.md) · [Contributing](../CONTRIBUTING.md)

## syncauth

One definition of how KySignOn signs a directory-sync event and how a product verifies it.
Before this, the sender signed the timestamp and body and at least one receiver verified the
body alone, so the two sides could not agree; and the signing secret also travelled as the
bearer token on every request. A receiver that accepts a forged deprovision, or that never
sees a real one, cannot tell either from a good event, which is the admission bar.

Scheme v1: HMAC-SHA256 over a canonical string binding the timestamp, the event type, the
event ID and the SHA-256 of the body, carried as `X-KySignOn-Signature: v1=<hex>` with the
timestamp, type and ID in their own headers. The key travels nowhere.

```go
// sender
h, _ := syncauth.Sign(secret, time.Now(), "user.deprovisioned", eventID, body)
h.Apply(req)

// receiver
mux.Handle("POST /api/sync", syncauth.Middleware(keyFn, syncauth.Options{Replay: syncauth.NewMemoryReplay(0, 0)}, 0, logReject)(handler))
```

An event ID is reserved when the request verifies. When the `Replay` is a
`syncauth.Forgetter` (the memory guard is), `Middleware` forgets the ID if the handler answers
anything but 2xx or panics, so the sender's retry runs again. An authenticated retry while
the first delivery is running receives 503 with `Retry-After: 1`; it is not acknowledged as
finished. Pending tracking belongs to one middleware instance in one process. Receivers
running multiple processes still need a shared pending/completed store. A `Replay` that is
not a `Forgetter` is never released, and must drop the ID itself when the handler fails. A retry of an event already
processed answers 200 `{"status":"duplicate_event"}` without calling the handler; `logReject`
still sees `ErrReplay`. A receiver that calls `Verify` itself does the same: `Forget` the ID
when processing fails, and answer `ErrReplay` with 2xx.

The memory guard samples the verifier's clock and admits timestamps atomically with
expiry/replay checks. It remembers an ID through `at + max(guard window, Verify window)`,
inclusive; a shorter configured guard window cannot admit a replay still accepted by
`Verify`. Custom or wrapped guards remain responsible for matching the verifier's clock
and complete acceptance window. Pending tracking does not add restart durability.

Pinned: every bound field changes the verdict (`TestVerifyBindsEveryField`); a missing
signature, a timestamp outside the window in either direction, and a short key each refuse
(`TestVerifyRefusesMissingStaleAndShort`); the replay guard forgets only what has left the window and refuses with
`ErrReplayGuardFull` rather than forget an ID it must remember (`TestReplayGuard`); the middleware reads a bounded body, fails closed when the key is not
configured, and hands the handler exactly the bytes that were signed
(`TestMiddlewareVerifiesAndReplaysTheBodyToTheHandler`); a failed or panicking handler
releases the ID and a processed one is acknowledged as a duplicate
(`TestMiddlewareReleasesFailedEventsAndAcksDuplicates`); `FuzzVerify` accepts only the
original tuple.
Overlapping success, failure and panic deliveries, forged pending retries and unrelated
events are covered by `TestMiddlewareDoesNotAcknowledgeInFlightDelivery`. Clock/window,
inclusive-expiry and bounded-capacity regressions cover the memory guard.
`TestMemoryReplayCannotReinsertAfterConcurrentExpiry` controls a fresh delivery and
failure release around expiry; sampling time outside admission's lock makes it fail.

## oidcverify

Verifies the ML-DSA-65 (RFC 9964 AKP JWK, Go 1.27+) and RS256 (RSA JWK) tokens KySignOn
issues against its JWKS, on the standard library. Five products parsed these with their own
code, and at least one read the claims without checking the signature. One wrong check of
`alg`, `aud`, `iss`, `exp` or `kid` accepts a token it should not.

```go
v := &oidcverify.Verifier{Issuer: cfg.IssuerURL, Audience: cfg.ClientID}
claims, err := v.VerifyWithNonce(ctx, idToken, session.Nonce)
mux.Handle("GET /api/me", v.Middleware(logReject)(handler))
```

Pinned: the issuer and JWKS URL must be HTTPS and the fetch follows no redirect, checked
before any request is made (`TestPlaintextIssuerIsRefusedWithoutARequest`,
`TestJWKSRedirectIsRefused`); only `ML-DSA-65` (on Go 1.27+) and `RS256` are accepted with
strict `alg`/`kty` binding so an RSA key can never verify an `ML-DSA-65` token or vice
versa, and `none`, `HS256`, `ML-DSA-44`, `ML-DSA-87`, and empty signatures are refused
(`TestVerifyRefusesAlgorithmConfusionAndBadSignatures`,
`TestMLDSA65AlgorithmConfusionAndMutations`); each standard claim is checked with one minute
of leeway and an audience array is refused unless the product opts in
(`TestVerifyRefusesEachBadClaim`); base64url must be unpadded and canonical so one token or
key has one encoding; JWKS entries that are not usable signing keys are ignored even under
the right `kid`, and duplicate signing `kid`s are refused
(`TestJWKSIgnoresNonRSAKeysUnderTheSameKid`, `TestMLDSA65JWKSFilteringAndDuplicateKid`);
an unknown `kid` triggers at most one rate-limited refresh whether the fetch succeeds or
fails, the fetch runs outside the lock so concurrent verifications share it, and a stale
key set outlives an issuer outage (`TestJWKSRefreshIsRateLimitedAndStaleSetSurvivesOutage`,
`TestUnknownKidDoesNotStallVerification`, `TestConcurrentUnknownKidsShareOneFetch`).

For multi-key issuers and `coreos/go-oidc` relying parties, `oidcverify` also provides
`MarshalMLDSA65PublicJWK`, `MarshalAKPPublicJWK`, `ParseAKPPublicJWK`, `MarshalRSAPublicJWK`,
`MarshalJWKS`, `SupportedAlgorithms`, `PreferredAlgorithm`, `ValidateJWKS`, and
`StrongJWKSTransport` (stdlib-only HTTP `RoundTripper` enforcing 3xx redirect refusal,
1 MiB cap, strict case-sensitive duplicate-rejecting JSON parsing, RSA ≥ 2048 bits, and
AKP `alg: "ML-DSA-65"` with exact 1952-byte raw public keys).


### Back-channel logout

`VerifyLogout` is the dedicated verifier for the KySignOn profile of
[OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation):

```go
logout, err := v.VerifyLogout(ctx, logoutToken)
// On success, atomically record (logout.Issuer, logout.JWTID) and invalidate
// matching sessions. Keep the replay record through logout.ReplayUntil.
```

It shares the verifier's ML-DSA-65 and RS256 signature checks, HTTPS JWKS cache,
issuer/audience checks,
clock and leeway. It requires exact `typ: logout+jwt`, numeric `iat` and `exp`, a nonempty
`jti`, a nonempty `sub` or `sid` (or both), and an `events` object whose
`http://schemas.openid.net/event/backchannel-logout` member is an object. `nonce` and
`token_use` must be absent, including null or empty values. Expiration must follow
issuance; tokens older than `MaxLogoutTokenAge` (five minutes) plus leeway are refused,
even with a later expiration. KySignOn currently issues two-minute tokens per attempt.
`ReplayUntil` is the earlier expiration/freshness cutoff, including leeway (one minute
by default). `ErrTokenType` reports a wrong token purpose; `ErrLogoutClaims` reports a
logout-specific claim failure; common signature, issuer, audience and time errors are
shared with `Verify`.

The returned `LogoutClaims` is separate from authentication `Claims`. With `SessionID`,
match the local sessions for this issuer/client and that session ID, checking `Subject`
when present. Without `SessionID`, end all this client's sessions for `Issuer` and
`Subject`. Never broaden an unknown session ID into a subject-wide logout. A missing
local session is an idempotent success. The receiving product owns the HTTP body limit,
durable replay check, session invalidation and audit transaction; this primitive verifies
only and deliberately holds no replay database. Store replay IDs across restart and check
them atomically with invalidation so concurrent deliveries cannot replay a logout.

`Reason` is the issuer's optional top-level `ky_reason` claim, exactly as sent. A missing
claim, or one that is not a string, gives an empty `Reason` and never fails the logout.
Treat an empty or unknown reason as an ordinary sign-out. A reason never widens the scope:
act on it only for the sessions this logout already names.

**Authentication compatibility:** `Verify`, `VerifyWithNonce` and `Middleware` now accept
only an absent/empty `typ`, `JWT`, or `at+jwt`, and reject any `events` claim. An ID token
with a logout type cannot authenticate, and ordinary ID/access tokens cannot authorize
logout. Numeric dates must be JSON numbers rather than quoted numbers, nulls or values
outside the supported integer range; payloads must be a single JSON object. Existing
KySignOn ID/access tokens use `JWT` and remain compatible. Neither authentication API
becomes an access-token-only verifier: products must still enforce their token-use policy.

The `oidcverify/logout_test.go` suite checks both logout scopes, malformed claims,
signatures, purpose separation through all three authentication APIs, JWKS reuse, and
exact freshness/replay boundaries with an injected clock.

## ssoroute

`Decide` compares exact lower-case ASCII domain names after strict,
non-transitional UTS #46 lookup and removal of one trailing dot. Unicode and
Punycode spellings compare alike; lookalikes do not match unless the lookup
profile normalizes them to the same bytes. Each decoded label may use at most
one script (excluding Common and Inherited characters). This deliberately
rejects some legitimate mixed-script labels. Invalid mailboxes and domains get
the same password response as an unconfigured domain. The domain list should be
small and come from trusted administrator configuration.

- **Hosted:** on an unauthenticated browser navigation, use `SafeReturnPath`
  on the requested target and pass the result unchanged to the existing OIDC
  start. Invalid targets fall back to `/`. Do not show a password route.
- **Self-hosted with SSO:** use a bounded, login-rate-limited POST for the email
  step. Call `WriteRoute(w, Decide(email, configuredDomains))` before any
  account lookup. Both route values use HTTP 200; every valid address in a
  domain must get the same status, body, and account-independent processing.
  Do not put the email or an authorization URL in that response. Show the explicit **Use a
  password instead** option on the SSO step. Installs without SSO keep their
  existing sign-in flow.
- **Loop protection:** call `ShouldAutoRedirect` before the automatic redirect,
  then set the value from `NewLoopMarker` in a host-only, `Secure`, `HttpOnly`,
  `SameSite=Lax` cookie with `Path=/` and `Max-Age` matching `LoopWindow`.
  A recent marker still blocks when replayed; invalid markers fail closed, and
  an authentic expired marker no longer blocks. On a callback error, render the
  error page directly rather than restarting sign-in. Render **Try again** when
  an automatic attempt is refused; explicit retry may clear the marker and start
  one new attempt. Clear it after successful sign-in. Use an app-specific random
  key shared by replicas, not a password or a key used by an unrelated service.
- **Hint:** use `WithLoginHint` on the configured OIDC authorization endpoint
  with the original email from the SSO step. If the email exceeds the 254-byte
  hint cap, omit the optional hint rather than truncating it. Do not accept the
  endpoint from the browser, use the hint as proof of identity, or log the URL.

The app owns session checks, OIDC state/nonce/PKCE, callback handling, and
mode gating. Native clients are unchanged.

## keyringhandoff

The relying-party half of KyIdentity's keyring handoff. It never sees the seed,
the subkey or `#kh=`.

- `ValidatePublicKey` accepts only the canonical unpadded base64url X-Wing
  public key (1622 characters). Padding, the standard alphabet, a second
  spelling of the last character, other lengths and the legacy P-256 key are
  refused.
- `WithKeyringPK` adds a validated `keyring_pk` to the configured authorization
  URL. Call it from a POST start route only; a GET start must reject
  `keyring_pk` so it never reaches an access log. It refuses `prompt=none`, an
  existing `keyring_pk`, a fragment and a non-HTTPS URL (loopback HTTP excepted).
- `Binding` is the record the callback stores on the session for one claim within
  `BindingTTL` (60 s). The app deletes it atomically on first claim, in its own
  database. It holds the spent `code` and `nonce`: `String`, `GoString` and
  `LogValue` print a placeholder, but do not log the JSON form.
- Return paths for these flows: use `ssoroute.SafeReturnPath`, which refuses
  absolute, `//host` and backslash forms. Do not put a fragment on the redirect.

## keyring1

Seals and opens the `keyring/1` envelope for native clients. Until now only ky-ui's
`keyring.js` could, in a browser. The envelope wraps one secret of one app under the 32-byte
subkey the keyring handoff delivers.

```go
ctx := keyring1.Context{App: "kydrive", OrgID: orgID, UserID: sub, Purpose: "recovery", KeyVersion: 1}
envelope, err := keyring1.Seal(subkey, ctx, secret)
secret, err := keyring1.Open(subkey, ctx, envelope) // clear(secret) after use
```

**Format.** `0x01 ‖ key_version (4, big endian) ‖ nonce (12) ‖ ciphertext ‖ tag (16)`, AES-256-GCM.
The wrap key is HKDF-SHA-256 of the subkey with 32 zero bytes as salt and
`app "/keyring-wrap/v1" 0x00 org_id 0x00 user_id 0x00 purpose 0x00 key_version` as info; the
same info is the additional data. `OrgID` and `UserID` are KyIdentity's `org_id` and `sub`.

**Refusals.** `ErrSubkey`, `ErrContext`, `ErrTooLarge`, `ErrFormat` and `ErrKeyVersion` are
decided from lengths and the header, before a key is derived or memory is used for the
content. `ErrOpen` is everything the tag refuses and does not say what differed. No error
carries an input. The purposes `master` and `backup` are refused, as in `keyring.js`: Chat
derives secrets under that same info.

**Limits of its own.** A plaintext may have 1 MiB and each context field 1 KiB; `keyring.js`
has neither limit. An empty `App` is refused here and accepted there.

Nonces are random, so one subkey and context may seal at most 2^32 envelopes. The package
does not count them.

**Not promised.** An older envelope of the same context still opens: it holds no date and no
counter. `Seal` and `Open` clear the wrap key they derive; the expanded AES key inside Go's
cipher cannot be cleared, and the caller owns the subkey and the plaintext.

Pinned: ky-ui's fixture opens (`TestKyUIFixtureOpens`); ky-ui's own `keyring.js`, copied to
`keyring1/testdata/`, opens Go's envelopes, refuses each changed byte, and Go opens its
envelopes (`TestKeyringJS`, run by CI's `wasm` job on Node 26); wrong subkey, app,
organisation, user, purpose or version, and short or over-long input
(`TestOpenRefuses`); every changed bit (`TestEveryChangedByteIsRefused`); context rules
(`TestContextIsChecked`); clearing (`TestWrapKeyIsCleared`); `FuzzOpen`.

## scim

The SCIM 2.0 client KySignOn provisions accounts with, and the RFC 7643 User type it shares
with a server. Before this the types, paths and status handling sat in KySignOn's sync engine,
where a 409 on create counted as a delivered account, later calls used local IDs the server
never issued, and generic targets got the suite signature instead of their bearer token. An
account that does not exist recorded as provisioned is the bar.

```go
c := &scim.Client{BaseURL: sys.URL, Token: sys.Token, HTTPClient: netguard.Client(5 * time.Second)}
created, err := c.CreateUser(ctx, user)          // keep created.ID; it is the handle from here on
if errors.Is(err, scim.ErrConflict) {
	created, err = c.FindUser(ctx, "externalId", user.ExternalID)
}
_, err = c.PatchUser(ctx, created.ID, scim.PatchOperation{Op: "replace", Path: "active", Value: false})
err = c.DeleteUser(ctx, created.ID)              // errors.Is(err, scim.ErrNotFound): already gone
```

Users only; groups, listing and bulk wait for a caller. `FindUser` takes `externalId` or
`userName`, the two attributes whose match it can check on the way back. `HTTPClient` is the
product's, so its outbound policy applies; the client adds what every product must not get
wrong.

Pinned: the base URL is HTTPS with a host and nothing else, and an empty token is refused,
before any request (`TestPlaintextOrMalformedBaseURLIsRefusedWithoutARequest`); a redirect is
refused and the bearer does not follow it (`TestRedirectIsRefusedAndTokenNotReplayed`);
resource IDs are path-escaped and an empty or dot ID never reaches the wire
(`TestResourceIDsAreEscapedAndRequired`); the filter value is quoted with `\` and `"` escaped
and any other attribute is refused (`TestFilterIsEscapedAndAttributeRestricted`); zero matches
is `ErrNotFound`, two is `ErrAmbiguous`, and one that does not carry the value is
`ErrMalformedResponse`, so a server that ignores the filter cannot hand back someone else
(`TestFindUserZeroAndManyResults`, `TestFindUserRefusesAUserThatDoesNotMatch`); 409 is
`ErrConflict` and a 2xx create without an `id` is `ErrMalformedResponse`
(`TestCreateConflictIsAnErrorNotSuccess`, `TestCreateWithoutAnIDIsAnError`); only 200, 201 and
204 are success, so a 3xx without `Location` or a 202 is not a completed delete, and `Ping`
needs a JSON object (`TestUnexpectedStatusesAreNotSuccess`); bodies are read to 1 MiB, error
detail is printable and short with the bearer token redacted out of it, and `Retry-After` is
surfaced capped at an hour and never negative (`TestOversizedSuccessBodyIsRefused`,
`TestErrorBodyIsBoundedAndPrintable`, `TestTokenIsRedactedFromErrorDetail`,
`TestRetryAfterIsBoundedAndNonNegative`); a transport error names the path, not the query
that carries a user identifier (`TestTransportErrorsDoNotCarryTheQuery`); the round trip
against a server that mints unrelated IDs uses those IDs throughout
(`TestLifecycleAgainstServerMintedIDs`).

## suitedir

The client for KyIdentity's suite directory (contract: KyIdentity-server
`docs/SUITE-DIRECTORY.md`):
the apps a user may open, for a cross-app switcher; the organisation's people who may open
the calling app, for a people picker or to resolve addresses; and a paired app's URL and shared
syncauth secret, so KyCalendar and KyPost pair without an operator copying either. Called
server to server with the app's own OAuth client credentials as HTTP Basic.

```go
dir := &suitedir.Client{Issuer: cfg.IssuerURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret}
apps, err := dir.Apps(ctx, claims.Subject)   // "" lists every launchable app
peer, err := dir.Peer(ctx, "kypost")
people, err := dir.People(ctx, claims.Subject, "ali", 10)   // picker: q 2-64 chars, limit 1-20 (0 = 10)
people, err = dir.Resolve(ctx, claims.Subject, []string{"alice@example.com"}) // 1-100 addresses
groups, err := dir.Groups(ctx) // suite groups for this app: poll every 60 s and reconcile
orgs, since, err := dir.Orgs(ctx, since) // multi-tenant KyIdentity: orgs changed after since
page, err := dir.GroupChanges(ctx, pos, gen, 0) // multi-tenant: one page of groups changed across orgs
if errors.Is(err, suitedir.ErrNoPeer) { /* not paired: use explicit config */ }
```

The app's own explicit configuration wins over the directory. Nothing is cached; apps
cache as they need.

Pinned: the issuer must be HTTPS (loopback http for tests), checked before any request
(`TestInsecureIssuerIsRefusedWithoutARequest`); a redirect is refused and the credentials do
not follow it (`TestRedirectIsRefusedAndCredentialsNotReplayed`); apps without an id, a name
or an HTTPS URL are dropped (`TestAppsSendsBasicAuthAndDropsInvalidEntries`); a peer needs
the requested client, an HTTPS URL and a base64 secret of exactly 32 bytes
(`TestMalformedBodiesAreErrors`); 401 is `ErrUnauthorized`, 404 `no_peer` is `ErrNoPeer`,
and any other status is neither (`TestStatusErrors`); bodies are read to 1 MiB
(`TestOversizeBodyIsRefused`). `People` and `Resolve` require a `sub`, drop people
without a sub or email, send no request for an empty address list, and follow the same
redirect, size and status rules; their errors carry no query (`TestPeople*`, `TestResolve`).
`Groups` reads to 8 MiB and drops entries with no ID, a repeated ID, a blank name, a slug
that is not lowercase ASCII words joined by single hyphens, an unknown state, or an active
group whose members are missing or contain an empty subject; archived groups always
come back with no members (`TestGroups*`). Because entries can be dropped, an app archives
a resource only on an explicit `GroupArchived`, never because its group is absent. The
reconcile contract is KyIdentity-server `docs/SUITE-DIRECTORY.md`, Suite groups.
`Orgs` (multi-tenant KyIdentity only; a single-tenant one answers 404) lists the
organisations that changed after `since`, following `next` cursors up to 100 pages of 500,
each page read to 4 MiB, and returns the revision to pass next time (`since` when nothing
changed; one less than the last revision when cut short at 100 pages, so orgs sharing it
are listed again rather than skipped, and an error when one revision fills every page). Unlike `Groups` it never drops an entry: an empty ID, an unknown status, quotas that
are not a JSON object, or a revision at or below `since` or lower than the one before fails
the whole call, so an app never moves past an org it did not apply (`TestOrgs*`). A repeated
cursor fails the call. Stop serving an org that is not `OrgActive`; drop its data only at
`OrgDeleted`.

One exception to that: `Org.Export` admits an export-only sign-in while the org's status keeps
other sign-ins out. `OrgDeletionScheduled` admits one without it, `OrgDeleted` never does. Such
a session takes the member's own data out and reaches nothing else. Only a JSON `true` sets it. Missing (an older KyIdentity) or
malformed is false and does not fail the call (`TestOrgsExport`). An app that mirrors orgs
stores it with the status, and sees a change like any other, by the org's new revision.

`GroupChanges(ctx, position, restoreGeneration, limit)` (multi-tenant KyIdentity only) reads
one page of the calling app's suite groups that changed after `position` across every org
`Orgs` lists: each a full `Group` snapshot with its `OrgID` and install-wide `Revision`.
Start from `""`; reconcile the page per org, then store `page.Position` and
`page.RestoreGeneration`, and call again at once while `page.More`. A failed call changes
nothing, so the next pass asks from the same place. Like `Orgs` it never drops an entry: an
org ID that is not a lowercase UUID, an empty or over-long ID, a blank name, a bad slug, an
unknown state, an archived group with members, an active group with missing or empty
member subjects, an entry not after the position or out of `(revision, id)` order, more
entries than `limit`, or a `next` that is not the last entry fails the page
(`TestGroupChangesRefusesMalformedPages`). Pages are read to 16 MiB. After a KyIdentity
restore a stored position answers `ErrResync` (a `*ResyncError` carrying the new
generation): reapply every group from `""` with it (`TestGroupChangesResync`).

`Erased(ctx, since)` reads erasure notices from a multi-tenant KyIdentity. Each
`ErasedSubject` carries the subject, its organisation UUID and a unique revision. These
notices survive account deletion. Use a separate checkpoint from `Orgs`. Apply all returned
notices before saving the returned revision. An empty result keeps the checkpoint. After
a restore, start both feeds at zero and call `Erased` with each returned revision until
it returns an empty list.

One call follows up to 100 pages of 500 notices, each limited to 1 MiB. The optional
`next` string must match the page’s last revision and becomes the next request’s `since`.
Any transport error, malformed page or out-of-order revision discards the entire call
and returns the supplied checkpoint. A single-tenant KyIdentity answers 404.
