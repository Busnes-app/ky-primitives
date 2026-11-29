# Witnessed key transparency, design

Date: 2026-11-29. **Status: draft for the owner's approval.** Nothing here is built.

Owner decision D7 (29 Nov 2026) asks for **a witnessed key-transparency log before launch**.
It covers the keys KyMessages, KyNotes and KyDrive clients see for the first time. It must be
in place before KyDrive group expansion. Every client also gets a fingerprint (safety number)
UI. At least one witness must hold a key that no Zentri staff member holds.

This spec is the shared design. ky-primitives holds the verifier that every client and server
uses. Each app then builds its own integration, described in §8.

It closes, once built: KyMessages H3 and Daybreak DB-H2; KyNotes H1 (the logged part) and
Daybreak DB-H1 and DB-H2; KyDrive F8, F14 (the witness part) and Daybreak DB-H4 (KD-3). It
also closes the "stale tail" residual in the Key Steward and KyVerify specs, on Enterprise
installs (§9).

References. A prefix names the repo:

| Prefix | Repo, branch, head |
| --- | --- |
| `steward:` | KyIdentity-server `master` `c128264`, `docs/superpowers/specs/2026-11-28-key-steward-design.md` |
| `kyverify:` | kyverify `main` `9eedafd`, `docs/specs/2026-11-29-kyverify-design.md` |
| `vault:` | kydrive-server `master` `0e9daa4`, `docs/superpowers/specs/2026-11-22-e2e-vault-design.md` |
| `kydrive:` | kydrive-server `master` `0e9daa4` |
| `kymsg:` | KyMessages-Native `main` `065b006`, `docs/superpowers/specs/2026-11-22-e2ee-design.md` unless a path is given |
| `kynotes:` | KyNotes-server `master` `fac5a5b` |

"Unproven" marks a claim this note did not check in code or by running it.

## 1. The problem, in one paragraph

Today each app's server hands out its members' public keys, and clients pin a key the first
time they see it (TOFU). That catches a later change, but not a substitute key served at first
sight. A hosted server can serve Alice and Bob different first keys for each other, and both
histories look consistent (kymsg `:58`, `web/src/crypto/identity.ts`; kynotes
`web/src/keyring.ts`; kydrive `internal/drive/vault.go`, first write wins). It can also
pre-enrol a key for a user who has not signed in yet. Signatures can't fix this, because the
substitute key signs its own statements. Only a public record that everyone sees the same way,
and that each user checks for their own name, can.

## 2. What key transparency gives, and what it doesn't

**Gives:**

- **One view.** Every client in a cell sees the same key for the same person at the same
  time. A server that shows two people two different keys must sign two different log
  states, and the witnesses refuse to cosign the second (§6).
- **Detection.** Each user's own devices check what the log says about them (§7,
  "Self-monitoring"). A key the server published for them, without them, is seen at their next
  check and raised loudly. That includes a key for a user who has not enrolled yet.
- **No silent rollback.** A key's version only goes up. A client never accepts an older log
  state than one it has seen.

**Doesn't give:**

- **Prevention of a short attack on an offline user.** If all of Bob's devices are offline,
  a substitute key is used until one comes back and sees it. KT turns a silent attack into a
  public, signed one. It does not stop it in advance. Fingerprint comparison (§10) does.
- **Protection inside an unverified web page.** A page the server serves can carry fake log
  keys. With KyVerify or a native app, the log and witness keys come from a signed build
  (§11). Without it, KT is only as good as the page (owner D8).
- **Room or vault membership.** KT says which key belongs to which account. Who may read a
  room, notebook or vault is each app's own signed state. KyNotes notebook authority is the
  exception, logged here because the Daybreak review asks for it (§8.2).

## 3. Decisions in this design

| # | Decision | Why |
| --- | --- | --- |
| 1 | **A verifiable map per cell**, CONIKS style: a sparse Merkle tree keyed by an opaque label, one root per epoch. Not a plain Sigsum-style log of entries. | A plain log proves an entry exists, not that it is the newest one for that person. A client would have to read the whole log to know. A map proves "this is the current value for this label" in one short proof. |
| 2 | **The map roots go into an append-only log** (RFC 6962 Merkle tree, C2SP `tlog-checkpoint`). Witnesses cosign its checkpoints (C2SP `tlog-witness`, `tlog-cosignature`). | This is the standard witnessed-log shape, the same one Sigsum and KyVerify use. Existing public witnesses can cosign it unchanged (unproven: that they accept our log). |
| 3 | **Per cell**, never per org. | The Cells decision (C1–C5): orgs never move between cells, and each app serves a list of cells. One log per cell needs one set of witnesses, not one per org. |
| 4 | **Labels are hashes of random IDs** (§5). No VRF. | Org IDs and user IDs are random UUIDs (KyIdentity `internal/store/installer_setup.go:384`; verify for every creation path, SCIM and HR included). A witness or auditor that sees only labels can't list users. A client that knows an ID can compute the label. A VRF would add a dependency outside the module's budget (`nodeps_test.go`) for little gain here. |
| 5 | **Versioned leaves.** A leaf is `(version, statement hash)`. A version only goes up by one. | A server that swaps a key and then swaps it back still leaves a version gap the user's devices see. |
| 6 | **The log keeps hashes; statements are public keys.** The full statement is served next to its proof. | The map holds no key material. A deleted statement leaves only its hash (§12). |
| 7 | **Proofs come with the key.** Each app's existing key route returns the statement and its proof. Clients never ask the log directly who someone is. | The app already checks that the requester is in the same org, so no new lookup oracle opens. |
| 8 | **Shared code in ky-primitives.** Labels, statements, the map and log proofs, checkpoint and cosignature checks, and the safety number. Go, and in browsers through `cmd/pqwasm`. | One implementation, one set of test vectors, the same way `xwing` and `hybridsig` are shared. |

## 4. Shape

```text
client ──key route──► app server ──submit / lookup──► KT log (one per cell) ──checkpoints──► witnesses
   ▲                                                         │                              │
   └──────── statement + map proof + epoch proof ◄───────────┘        cosignatures ◄────────┘
   └──────── cosigned checkpoint (from the app, and from a static URL apart from the app servers)
```

- **The KT log** is a small service per cell, run by Zentri. It takes statements from the
  cell's app servers, builds one map root per epoch, appends the root to its epoch log, signs a
  checkpoint and collects cosignatures. It is not the security boundary: the witnesses and the
  users' own checks are.
- **Witnesses** each keep the newest checkpoint they have cosigned and cosign a new one only if
  it extends it. An **auditing witness** also checks the map change between epochs (§6) before
  it cosigns.
- **App servers** check what they can (the statement's signature and that it names the signed-in
  account), submit it, and attach proofs to every key they serve.
- **Clients** check every proof, keep the newest checkpoint they have seen, and watch their own
  labels.

## 5. What is logged

### Labels

```text
label = SHA-256("ky-kt/label/v1" ‖ 0x00 ‖ cell ‖ 0x00 ‖ org_id ‖ 0x00 ‖ subject ‖ 0x00 ‖ kind)
```

`subject` is the KyIdentity account subject for a person, or the app's object ID for an object
(a KyNotes notebook). Each kind is one row of this table:

| Kind | Subject | Value the statement carries | Signed by | App |
| --- | --- | --- | --- | --- |
| `kymessages.master` | user | the master public key (hybrid ML-DSA-65 + Ed25519, kymsg `:45`) | that key | KyMessages |
| `kymessages.devices` | user | hash of the newest signed device list, with each device's X-Wing key and signed `kind` | the master key | KyMessages |
| `kynotes.identity` | user | the identity public key (3249 bytes, kynotes `docs/PQC.md`) | its HybridSig part | KyNotes |
| `kynotes.authority` | notebook | hash of the newest signed notebook authority statement (§8.2) | a steward of the previous statement | KyNotes |
| `kydrive.user-key` | user | the vault user key (`vault.Key`: age recipient + signing, kydrive `internal/vault/recovery.go:22`) | its signing key | KyDrive |
| `steward.chain` | install | hash of the newest Key Steward statement | the steward | Enterprise only (§9) |
| `steward.access-log` | install | hash of the newest steward access-log entry | the steward | Enterprise only (§9) |

Device keys enter through the device list: KyMessages wraps to devices, so other members need
the list. KyNotes phones and KyDrive devices receive keys only from their own user's devices,
so only the user-level key is logged for them. Bots under D16 are devices in their owner's list.

### Statements

A statement is canonical JSON, signed with ky-primitives `hybridsig` under the domain
`ky-kt-statement-v1`. Both halves must verify.

| Field | Meaning |
| --- | --- |
| `cell`, `org`, `subject`, `kind` | The label's inputs. A client recomputes the label from these. |
| `version` | 1, 2, 3 … The map leaf names it. |
| `previous` | SHA-256 of the statement at `version − 1`, empty at 1. |
| `action` | `publish` (version 1), `rotate` (signed by the old key as well), `reset` (not chained, for a lost key or account recovery), `retire` (no key from now on). |
| `value` | The kind's value from the table, base64. KT does not interpret it. |
| `created` | Time, informational. |
| `signature` | By the new key (proof of possession), or for the hash kinds by the signer the table names. |
| `previous_signature` | `rotate` only: by the previous key. |

A `retire` may be signed by the app server's KT key instead of a user key, so an erased
account can be closed (§12). Clients treat `retire` only as "wrap nothing to this label any
more". It can never introduce a key, so a forged one costs availability, never secrecy. The
Key Steward spec uses the same rule for its `retire` (`steward:` §10).

### The map and the log

- **Map:** a sparse Merkle tree of depth 256 over labels, SHA-256, with domain-separated leaf
  and node hashes and a fixed empty-subtree hash. Proofs carry only non-empty siblings plus a
  bitmap. A proof of absence is the same shape, ending at an empty node or at another label's
  leaf. A leaf hashes `version ‖ statement hash`.
- **Epochs:** one map root per epoch, at most one change per label per epoch (the log queues
  the rest). Recommended interval: 60 seconds, skipped when nothing changed (Q5).
- **Epoch log:** an RFC 6962 tree whose leaf `n` is
  `SHA-256("ky-kt/epoch/v1" ‖ cell ‖ n ‖ map root ‖ time)`. Its checkpoint is a C2SP signed
  note. The origin line names the cell, for example `kt.zentri.me/us-east-2`.
- **Signatures on the checkpoint:** the log signs with Ed25519, as C2SP witnesses expect, and
  with `hybridsig`. Clients require both. Witness cosignatures are Ed25519 (`tlog-cosignature`
  v1, which carries a timestamp). So KT makes no post-quantum claim (theme T14). A log
  signature isn't harvested and broken later: forging it needs a quantum computer at the time
  of the attack (Q12).
- **Versioned formats:** the label, leaf, node and epoch domains all end in `/v1`. A new format
  is a new log with a new origin, never a reinterpretation.

## 6. Witnesses

### What a witness checks

- **Every witness** (C2SP `tlog-witness`): the new checkpoint is signed by the pinned log key,
  and a consistency proof shows it extends the last one it cosigned. It cosigns with a fresh
  timestamp. It never cosigns two checkpoints of the same size with different roots. So two
  conflicting checkpoints can both pass a client's threshold only if some witness that both
  cosigner sets share has misbehaved. The threshold below is built so that every such shared
  witness is an independent one.
- **An auditing witness** also fetches the epoch's change set from the log: each changed label
  with its old and new leaf, and the proofs for both. It checks that the new root follows from
  the old one by exactly those changes, that no label disappeared, that a new label starts at
  version 1, and that each changed version went up by exactly one. Only then does it cosign.
  This holds for every label, including users whose devices are all offline.

The auditing witness is a small program in ky-primitives, `cmd/kt-witness`, so that a party
outside Zentri can build it from a short, tagged, public source. It keeps its state and key
apart from anything Zentri runs, as KyDrive's vault witness does (`kydrive:cmd/vault-witness`).

### The client's threshold

Clients pin, in their build, the log keys and the witness keys of each hosted cell, and require:

- the log's two signatures;
- a cosignature from Zentri's own witness;
- cosignatures from **a strict majority of the pinned non-staff auditing witnesses**: 1 of 1,
  2 of 2, 2 of 3, 3 of 5.

**Why a majority.** Any two majorities of the same list share at least one non-staff witness.
That witness would have to cosign both sides of a fork, which an honest witness never does. So
a split view needs Zentri and at least one independent witness to misbehave together. A weaker
rule, such as "Zentri plus any one of two", fails this: one fork can carry Zentri and the first
independent witness, and the other fork Zentri and the second. Neither independent witness
breaks its own rule, and the client accepts both. Zentri's own cosignature adds nothing to the
intersection, so it never counts towards the independent quorum.

Public witnesses (Q3) add cosignatures but don't count towards the threshold at launch. The
list and the threshold ship in the client build and change only with a client release, as
KyVerify's witness keys do (`kyverify:` §1). A release that changes the list keeps the majority
rule over the new list. A `kt.Policy` check refuses any policy whose accepted non-staff signer
sets don't all pairwise intersect (§14).

### Who the witnesses are (owner D7, KyDrive F14)

- **Zentri's witness**, run by Zentri on separate hosts, catches Zentri's own mistakes. It
  doesn't count as independent.
- **Non-staff auditing witnesses**, under contract. D7 needs at least one.
  - **Availability follows from the majority.** With one witness, or with two, every one of
    them is required, so any outage blocks first-sight keys (§7). Three witnesses at 2 of 3
    tolerate one outage. Launch can go ahead with one, and the target is three (Q3, Q4).
  - The requirements in the contract:
    - **Independence:** the operator is not Zentri staff, a contractor of Zentri for anything else,
      or Zentri's hosting provider.
    - **Key custody:** the operator makes the key on its own hardware (an HSM, or a device such
      as the Armored Witness, unproven for our protocol), never exports it, and publishes its
      public key on its own website. Zentri never holds a copy.
    - **Software:** the operator builds `kt-witness` from a tagged release itself.
    - **Right to publish:** the operator may publish evidence of a split view or a bad change
      set without Zentri's consent. Zentri may not end the contract because of a publication.
    - **Payment:** a fixed annual fee that covers hosting and on-call. It is not per cosignature
      and does not depend on what the witness finds. Notice to end is at least six months, so a
      replacement can be recruited and pinned in a client release first.
    - **Service level:** 99.9% monthly. While the quorum is short, first-sight keys wait,
      and after 24 hours so do new wraps to pinned keys (§7). Nothing already held is lost.
- **Recruiting.** Ask organisations that already run transparency witnesses or work on them
  (for example the Sigsum maintainers, operators in the transparency.dev witness network, a
  university security group, or a digital-rights non-profit), with the contract terms above.
  Who signs is the owner's choice (Q3). Unproven: that any of them will take an auditing
  witness for a commercial service.

## 7. Client verification

### Checking a key before using it

When a client receives a key it will wrap to (a colleague's master key or device list, a
notebook member's identity, a vault member's user key), the app's route gives it:

1. the statement;
2. the map proof for the statement's label, at the newest epoch of the checkpoint;
3. the epoch log inclusion proof of that epoch;
4. the cosigned checkpoint, and a consistency proof from the newest checkpoint the client
   already holds.

The client checks, in order: the checkpoint's signatures and threshold (§6); consistency with
what it holds (it never goes back); the epoch inclusion; that the epoch is the newest in the
checkpoint (an older epoch could show a key that has since been rotated); the label recomputed
from the statement's own fields; the map proof; that the leaf's hash is the statement's hash and
its version the statement's version; the statement's signature. Then the app's own checks run,
unchanged.

**Freshness.** For a first sight, the checkpoint's newest qualifying cosignature must be at most
**10 minutes** old. For a key already pinned, a new wrap (a new Megolm session share, a new
notebook envelope, a vault wrap) needs a check against a checkpoint at most **24 hours** old, so
a rotation away from a compromised key reaches every sender within a day (Q5). Cosignatures
are refreshed every minute even when no epoch is added, so freshness doesn't need new epochs.
Clients fetch the newest cosigned checkpoint from the app and from a static URL apart from the
app servers (object storage behind a CDN), and use the newer one.

**The pin.** A client pins `(label, version, statement hash)`, not just a fingerprint. A higher
version later must come with every statement in between. A `rotate` signed by the pinned key is
accepted quietly, with a notice. A `reset` is a key change: the app's existing change UI shows
it (kymsg `:167-188`), and a contact marked verified goes back to unverified. A version gap, or
a `previous` that doesn't match, is a broken chain: the client wraps nothing to that label and
says so.

**When there is no proof** on a hosted origin, the key is "not in the key log". The client
wraps nothing to it and shows why. This is the blocked state the Daybreak reviews ask for. On a
self-hosted install without KT, clients keep today's TOFU and fingerprints (§11).

### Self-monitoring

Each signed-in device checks its user's own labels at start, then hourly while it runs, and
before it publishes a new statement. It knows which statements its user made: each is signed by
a key the user's devices hold, and a `reset` the device made itself is recorded locally before
it is submitted. A statement it can't account for is an alarm:

> A key that none of your devices made was published for your account at (time). If you did
> not just recover your account, your administrator or Zentri support should know.

The device then publishes a `reset` back to its own key, which every peer sees as a key change.
A user's **first** device checks that each of its labels is empty (version 0) before it
publishes version 1. A label that already has a value means a key was published before the user
enrolled, and that is the same alarm. This is how KT catches the pre-enrolment case (KyDrive F8).

The steward holder's KyVerify watches `steward.chain` and `steward.access-log` the same way on
Enterprise (§9).

### Gossip

The witnesses carry the anti-split-view weight, so clients don't need to gossip with each other
for safety. Two cheap extras are recommended:

- Clients fetch checkpoints from the static URL as well as from the app (above).
- KyMessages puts the hash of the newest checkpoint its sender holds inside the encrypted
  content of each message. A recipient holding a different checkpoint of the same size has
  proof of a split view (Q10).

### On a split view

A split view is two checkpoints for one cell, each with valid log signatures, that no
consistency proof can join: the client saw it in a proof, in a message, or between the app and
the static URL. The signed pair is the proof. The client then:

- stops every first sight and every new wrap in that cell, and says why in a persistent banner;
- keeps decrypting what it already has (read-only), so no user loses data;
- sends the two checkpoints, and nothing about the account, to the non-staff witnesses' evidence
  endpoint and to Zentri (Q10);
- comes out of this state only through a client release that changes the cell's pinned log key,
  because a log that signed a fork can't be trusted again.

A failed consistency proof from the app alone, without a second signed checkpoint, is treated
as an outage: first sights wait, and nothing is reported.

## 8. Integration in each app

Every app follows the same pattern: its client publishes a statement whenever it publishes or
changes one of the keys in §5; its server checks and submits it; its key routes return proofs;
its clients verify before wrapping (§7) and watch their own labels. The ky-primitives `kt`
package does all the KT checks. The apps own the `value` encodings and the UI.

The KyMessages and KyNotes workers post what they need from the log in the board folder
`zentri-hostile-review`. None had posted when this draft was written. This section is the
proposal they should check, and any change goes into this spec before the build.

### 8.1 KyMessages (H3, Daybreak DB-H2)

- **Publish:** the master key at identity creation and reset (`kymessages.master`); the device
  list hash at every signed list change (`kymessages.devices`). The device list already carries
  an epoch and is signed by the master key (kymsg `:102-111`); KT adds one view of it for all
  members. Logging each device's X-Wing key and signed `kind` in that list is also one of
  Daybreak DB-M2's two fixes, and it makes `require_kyverify` (`kyverify:` §5) hold on first
  contact.
- **Verify:** before a first sight of a colleague's master key; before sharing a Megolm session
  or a call key with a device, against the device list's logged hash.
- **The existing TOFU pins stay** as the local record (kymsg `:167-202`). KT changes what may be
  pinned: only a logged key, at the newest epoch.
- **Server:** `internal/e2eeid` checks a statement against the identity write it rides on,
  submits it, and attaches proofs to the identity and device-list reads.

### 8.2 KyNotes (H1, Daybreak DB-H1, DB-H2)

- **Identity:** `kynotes.identity` at identity creation, PQ upgrade and reset. The browser's
  `keyring` and the MCP bridge's `trust.go` stop pinning a first-seen identity. Each needs a
  logged proof at the newest epoch, and makes no envelope for a recipient without one. This
  turns DB-H1's first-contact state into "not in the key log" instead of "fresh and send".
- **Notebook authority** (DB-H2: steward roles come from signed, logged state). A new signed object per notebook: the **authority statement** `{container, serial,
  previous, stewards: [user IDs], generation}`, signed with HybridSig by a steward named in the
  previous statement. The creator signs serial 1. Its hash is logged under `kynotes.authority`.
  A client accepts an envelope, a role or a generation only from the logged authority chain,
  never from a server row. An admin who creates a team becomes its owner (kynotes team-keys `:17`), so
  the admin signs serial 1 and hands over through a signed serial 2; the KyNotes worker settles
  that flow.
  KyNotes' interim steward pinning rule (batch KN-3) stays until this ships.
- **Verify:** before an envelope is sealed to an identity, and before one is accepted from a
  sender.

### 8.3 KyDrive (F8, F14, Daybreak DB-H4, batch KD-3)

- **Publish:** `kydrive.user-key` at vault enrolment, recovery replacement (`reset`) and
  erasure (`retire`). The server's first-write-wins insert (kydrive `internal/drive/vault.go:32`)
  stays as a server rule. It no longer decides trust.
- **Verify:** before a manager's client wraps a vault key to a member, before group expansion
  wraps one to anyone, and when a device link transfers the user key. `pkg/vaultclient` takes
  the cell's KT trust root from the client build (Daybreak DB-H4).
- **Group expansion waits for this** (D7). Each member key in an expansion needs its own proof.
- **The vault witness stays** for vault-head freshness (vault spec "Freshness"). The same
  non-staff party should run it, so F14's independence is met by one contract (Q6).

## 9. How it fits the Key Steward and KyVerify

**The Key Steward (Enterprise only).** The steward exists only on single-tenant Enterprise
installs (`steward:` §3), and the hosted log never holds a steward label. On an Enterprise
install, KT runs as one cell with its own log, in phase 2 (Q8):

- `steward.chain` logs the newest steward statement's hash, `policy` included. A client that
  has never seen the newest policy can no longer be shown a chain cut off before it, because the
  logged version is higher. This closes the stale tail in `steward:` §9 and §10 and
  `kyverify:` §5.
- `steward.access-log` logs the access log's head. KyVerify appends the entry to KyIdentity
  (`steward:` §9, "Order"), then waits until a cosigned checkpoint includes the new head, and
  only then re-wraps. Members' clients compare the logged head with KyIdentity's and the app's.
  A frozen tail now needs a fork the witnesses would refuse.
- The managed and out-of-band steward pins stay (`steward:` §10). On Enterprise the customer
  runs the servers and holds the steward, so KT protects against a compromised server, not
  against the customer's own admin, the same boundary the steward spec draws.

**KyVerify and Sigsum.** KyVerify logs release manifests in the public Sigsum log, with Sigsum's
witnesses (`kyverify:` §1). That proves *which code* a client runs. KT proves *which keys* that
code uses. They meet in two places:

- The KT verifier, the pinned log keys and the witness keys ship inside the signed KyVerify
  package and the native apps. So their KT checks hold against the hosted operator. A
  server-served page carries its own copies and is only as good as its server (§11).
- KT does not log into Sigsum. Sigsum's leaves are signed checksums, so it can't serve a map,
  and anchoring checkpoints into it gives public evidence but no per-client split-view check.
  Anchoring each cell's checkpoint into Sigsum hourly is a cheap later addition (Q7).

## 10. Fingerprints and safety numbers (D7)

- **Every member shows a fingerprint** in each app: in the member list, on the profile, and in
  the key change notice. KyMessages already defines its master fingerprint (kymsg `:167`);
  KyNotes and KyDrive use their keys' existing fingerprints.
- **A safety number per pair of accounts and app**: `kt.SafetyNumber(appLabel, a, b)` in
  ky-primitives, 60 decimal digits in groups of five, over both fingerprints in a fixed order,
  with a QR form. One encoding in every app (Q9).
- **A verified state.** A user who compared the number marks the contact verified. A `reset` or
  any change that is not a chained `rotate` drops it back to unverified and blocks key flow until
  the user accepts the change. The UI states, from weakest: not in the key log (nothing is
  wrapped); logged; verified.

## 11. Where KT is required

- **Hosted cells:** always. The hosted origins and their cells' log and witness keys are built
  into KyVerify, the native apps and the web bundles. A hosted client that gets "no KT here"
  from a server refuses, the same way the steward's hosted-origin list works (`steward:` §3).
- **Unverified web pages (owner D8):** they run the same checks, with log and witness keys from
  the page bundle, and keep the "Code not verified" notice. They may wrap to a logged key.
  Against the hosted operator that is no stronger than the page (Q13).
- **Enterprise:** phase 2, a log per install (Q8).
- **Self-hosted, not Enterprise:** off by default. An operator may run a log and pin it through
  managed config. Single-tenant behaviour stays byte-identical when KT is off.
- **The multi-tenant gate:** each app's hosted gate list (X1) adds "KT verification on, for
  every first-sight key". Multi-tenant startup stays refused until it is built.

## 12. Privacy

| Party | Sees |
| --- | --- |
| Public, and every witness | Per cell: how many epochs, and when. No labels, no counts of users. |
| Auditing witnesses | Per epoch: which opaque labels changed, and their leaves. So: how many key events, and how often one opaque label changes. Not who. |
| Members of an org | Statements for their own org's labels, through the app, as today. |
| Someone outside the org | Nothing. The app's key routes check the org, and a label needs the org and user IDs. |
| A former member who kept IDs | Whether a former colleague's key changes (one label's version). Stated, accepted. |
| Zentri, as log operator | Everything the app servers already see. |

- A proof of absence may end at another label's leaf. That shows an opaque label and its version,
  nothing more.
- **Erasure.** The map is append-only, so a leaf stays. On account erasure the app publishes a
  `retire`, and the log and the app delete the statements' bodies. What stays is a hash under a
  label made from IDs that no longer exist anywhere. On org purge, every label of the org is
  retired the same way. Whether a leftover hash counts as personal data is a question for the
  privacy policy (claims register, D18), not a design blocker.
- **Cells:** the log refuses a statement whose `org` has a `home_region` it doesn't serve, on its
  submit route, as every way in must (Cells C1–C5). Object storage for tiles and checkpoints sits
  under the cell's prefix, `kt/cells/<cell>/`.

## 13. Interfaces

**KT log, per cell.** Routes are private to the cell's app servers unless marked public:

| Route | Who | Does |
| --- | --- | --- |
| `POST /v1/statements` | app servers (suite client authentication, cell network policy) | Checks the statement's signature, label inputs, `version` and `previous`; queues it for the next epoch. `409` on a stale version. |
| `GET /v1/lookup?label=` | app servers | The leaf, the statement chain from a given version, and the proofs of §7. |
| `GET /v1/checkpoint` | public | The newest cosigned checkpoint. Also copied to the static URL. |
| `GET /v1/tile/…` | public | The epoch log as C2SP `tlog-tiles` (unproven: tiles suit the 60 s cadence). |
| `GET /v1/changes/{epoch}` | auditing witnesses (their key) | The change set of §6. |

Witnesses take checkpoints through C2SP `tlog-witness` `add-checkpoint`.

**ky-primitives `kt` package** (root module, standard library and x/crypto only):

- `Label(cell, org, subject, kind)`; `Statement` with `Verify` and canonical encoding;
- `VerifyMapProof`, `VerifyInclusion`, `VerifyConsistency`;
- `ParseCheckpoint` and `VerifyCosigned(checkpoint, policy)`;
- `TrustRoot` (log keys, witness keys, threshold, origin per cell) and a client `State` that keeps
  the newest checkpoint and refuses to go back;
- `SafetyNumber`;
- the same functions in `cmd/pqwasm` for browsers;
- `testdata/kt-vectors.json`, a cross-language contract like `xwing/testdata/vectors.json`.

**App key routes** gain a `kt` object beside the key they already return: `{statement,
map_proof, epoch, epoch_proof, checkpoint, consistency}`.

## 14. Build plan

1. **ky-primitives `kt`**: the package, vectors and pqwasm exports in §13; `cmd/kt-witness`
   with the audit check.
2. **The KT log service** (Q1): submit, epochs, map storage in the cell's PostgreSQL, checkpoint
   signing, cosignature collection, the static copy, Cells refusals.
3. **Witnesses**: the contract, the non-staff operator's key ceremony, and the client builds that
   pin their keys (owner, Q3, Q4).
4. **KyMessages, KyNotes, KyDrive**: §8, each in its own repo and batch (KM-2, KN-3, KD-3).
   KyDrive group expansion waits for KD-3.
5. **Fingerprints and safety numbers** in each client (§10). These don't wait for steps 1-3 and
   can ship first (D7 "fingerprint UI as well").
6. **Enterprise** (phase 2): a log per install, `steward.chain` and `steward.access-log`, and
   KyVerify's wait before re-wrap (§9).

Each rule gets a test that fails with its check removed:

- **Split view:** two checkpoints of one size with different roots, each log-signed: a client
  holding one refuses the other and blocks wraps. A witness cosigns only one of them.
- **Threshold:** a checkpoint without a non-staff majority, with a stale cosignature, or with an
  unpinned witness key is refused for a first sight.
- **Quorum intersection:** for each policy the clients ship, a test lists every accepted set of
  non-staff cosigners and asserts that every pair shares one. `kt.Policy` refuses "Zentri plus
  any one of two". With two pinned non-staff witnesses, a checkpoint cosigned by Zentri and only
  one of them is refused.
- **Rollback:** a checkpoint smaller than the client's, or an epoch older than the checkpoint's
  newest, is refused.
- **Wrong label:** a statement whose fields hash to another label, or a proof for another label,
  is refused.
- **Versions:** a gap, a repeated version, or a `previous` that doesn't match is a broken chain.
- **Audit:** a change set that drops a label, lowers a version, raises one by two, or doesn't
  produce the new root makes `kt-witness` refuse to cosign.
- **Self-monitoring:** a statement for the user signed by a key no device holds raises the alarm;
  so does a version 1 that exists before the first device enrols.
- **No proof on hosted:** a key without a proof gets no wrap in each app (KyMessages session
  share, KyNotes envelope, KyDrive vault wrap and group expansion).
- **Retire:** a `retire` stops new wraps and never admits a key.
- **Cells:** a statement for an org of another cell is refused on submit.
- **Freshness:** a first sight against a checkpoint 11 minutes old waits; a new wrap to a pinned
  key against one 25 hours old waits.

## 15. Questions for the owner

| # | Question | Options | Recommendation |
| --- | --- | --- | --- |
| Q1 | Where the KT log service lives | (a) a new public repo; (b) inside KyIdentity; (c) in ky-primitives `cmd/` | (a) a new public, MIT repo `ky-transparency`. Three apps write here, and a separate service keeps that write path out of KyIdentity. Public, so witnesses and auditors can read what they check. |
| Q2 | The map construction | (a) our own sparse Merkle tree, §5; (b) the IETF KEYTRANS protocol; (c) Meta's AKD (Rust) | (a) now, with versioned domains and vectors. KEYTRANS is still a draft (unproven: its status this month), and AKD would put Rust and a VRF into every client. Revisit KEYTRANS when it is an RFC; a move is a new log (§5). |
| Q3 | Who the non-staff witnesses are, and the budget | Named candidates in §6 | Launch with at least one paid auditing witness on the §6 terms, and contract three, so 2 of 3 tolerates one outage. The owner names them and sets the fee. Ask public witnesses to cosign too, as a bonus that doesn't count toward the threshold. |
| Q4 | The client's witness threshold | Zentri + any one non-staff; Zentri + a strict majority of non-staff; all non-staff | Zentri's witness plus a strict majority of the non-staff ones (§6). "Any one of two" is refused, because two forks could each carry a different independent witness. Two witnesses give no outage slack; three do. |
| Q5 | Epoch and freshness | Epoch 10 s – 5 min; first sight 5 – 30 min; pinned 1 h – 7 days | 60 s epochs; 10 min for a first sight; 24 h for a new wrap to a pinned key. A new member waits at most about a minute to be reachable. |
| Q6 | KyDrive's vault witness | Keep it; fold vault heads into KT | Keep it at launch, run by the same non-staff party. Folding needs the witness to check vault records, which KT's hash-only leaves can't. Revisit after launch. |
| Q7 | Sigsum anchoring of KT checkpoints | None; hourly anchor | None at launch. Add an hourly anchor later for public, long-lived evidence. |
| Q8 | KT on Enterprise | At launch; phase 2; never | Phase 2, after hosted. It closes the steward stale tail. The witness there is Zentri's, plus any the customer names. |
| Q9 | Safety numbers | Per app with one encoding; one suite identity key | Per app with one shared encoding now. A suite identity key that signs each app's key is a separate design. |
| Q10 | Split-view evidence | Send automatically; ask the user; keep local | Send automatically to the non-staff witnesses and Zentri. It is two signed checkpoints and nothing about the account. Also add the KyMessages checkpoint hash in messages. |
| Q11 | KyMessages room rosters in KT | Log a roster head per room; don't | Don't. Room membership is KyMessages' own state, handled in that app. |
| Q12 | Post-quantum signatures on checkpoints | Ed25519 only; Ed25519 + hybridsig from the log; wait for a C2SP PQ cosignature | The log signs both. Witnesses cosign with Ed25519 until C2SP defines a PQ cosignature. No PQ claim for KT. |
| Q13 | Wraps from unverified web pages | Allow wraps to logged keys, with the notice; no first-sight wraps without KyVerify | Allow, with the "Code not verified" notice, the same as D8 for decryption. KyNotes DB-H1's fix accepts a witnessed proof as enough. |
