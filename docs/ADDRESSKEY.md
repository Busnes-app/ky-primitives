# Address keys

[Overview](../README.md) · [Assurance case](ASSURANCE-CASE.md) · [Contributing](../CONTRIBUTING.md) · [Strong cryptography](STRONG-CRYPTO.md)

## addresskey

Calculates the OpenPGP keys of one mail address from a 32-byte secret. An app that has the
secret has the keys of every address and stores none of them. It needs Go 1.27 for
`crypto/mldsa`; on Go 1.26 the package builds to nothing. Standard library only.

```go
k4, err := addresskey.V4(secret, "quiet.otter@example.test")  // Ed25519 + X25519
k6, err := addresskey.V6(secret, "quiet.otter@example.test")  // ML-DSA-65+Ed25519 + ML-KEM-768+X25519
m, err := addresskey.Member(secret)                           // the key ring member that carries the secret

publish(k6.Certificate)   // public packets
open(k6.Private, message) // the same key with its secrets, not locked: keep it in memory only
```

**Frozen.** The same secret and address give the same packets, byte for byte, with every
version of Go and of this module. The calculation is `v1` (`Version`); a change is a new
version beside it. Otherwise mail that was encrypted to a key from here could not be opened again.

**Calculation.** HKDF-SHA-512 with the secret as key, no salt, and
`info = "kypost-address-key/v1" ‖ 0x00 ‖ label ‖ 0x00 ‖ address`:

| Label | Bytes | Gives |
|---|---|---|
| `v4-sign` | 32 | Ed25519 seed, primary key, algorithm 22 |
| `v4-encrypt` | 32 | X25519 secret, subkey, algorithm 18, KDF parameters `03 01 0a 09` |
| `v4-salt` | 16 + 16 | Salt notation of the user ID's signature, then of the subkey's |
| `v6-sign` | 32 + 32 | Ed25519 seed, then ML-DSA-65 seed, primary key, algorithm 30 |
| `v6-encrypt` | 32 + 64 | X25519 secret, then ML-KEM-768 seed `d ‖ z`, subkey, algorithm 35 |
| `v6-salt` | 32 + 32 + 32 | Salt of the direct-key signature, the user ID's, the subkey's |
| `member-salt` | 32 + 32 | `Member`, with an empty address: direct-key signature, user ID's |

**The form in the secret packet.** All values are stored as HKDF gives them, except the v4
X25519 secret, which is clamped and then reversed. The two v4 secrets are OpenPGP numbers, so
leading zero bits are left out. The v6 X25519 secret is stored neither clamped nor reversed.

**The address.** `Normalize` changes only `A` to `Z`, byte by byte. It refuses everything that is
not one plain ASCII address of at most 254 bytes; an international domain has to be in its
`xn--` form.

**Certificates.** The user ID is the bare address. All times are 2026-12-01 00:00:00 UTC
(`CreatedAt`), and nothing expires. ML-DSA-65 signs in the deterministic form of FIPS 204.
Hashed subpackets, in this order (`!` is critical); there are no unhashed ones:

| Signature | Hash | Subpackets |
|---|---|---|
| v4 `13`, user ID | SHA-256 | `2!`; `11` = `09 07`; `16`; `20` salt; `21` = `08`; `22` = `00 02`; `25` = `01`; `27!` = `03`; `30` = `01`; `33` |
| v4 `18`, subkey | SHA-256 | `2!`; `16`; `20` salt; `27!` = `0C`; `33` |
| v6 `1F`, primary key | SHA-512 | `2!`; `11` = `09 07`; `21` = `0A 08`; `22` = `00 02`; `27!` = `03`; `30` = `09`; `33!`; `39` = `09 02 07 02` |
| v6 `13`, user ID | SHA-512 | `2!`; `25` = `01`; `33!` |
| v6 `18`, subkey | SHA-512 | `2!`; `27!` = `0C`; `33!` |

**The member.** `Member` is a v6 Ed25519 key (algorithm 27) without a subkey, with the user ID
`Address keys`. Its private key is the secret. It is a way to keep the secret in an ordinary
key ring. It must never sign, never be published and never be offered as a recipient's key.
Find it by the fingerprint stored with each address, not by its form.

**Checking a certificate without the secret.** A server that is asked to publish a certificate calls
`CheckV4` or `CheckV6` with the address. They make the certificate again from its public keys, salts and
signatures and compare every byte, so they accept only the form above, with valid self-signatures and
subkeys that can be encrypted to. Curve points must be in their one canonical form and not of low order:
anybody can sign for an Ed25519 key of low order. They return the fingerprints, or `ErrCertificate`, or
`ErrAddress` if the address isn't one. They can't tell from which secret the keys come, or whether they
come from one at all.

**What the caller has to do.** Store with each address the version, the member's fingerprint
and both certificates' fingerprints, and compare a calculated fingerprint with the stored one
before use. Whoever has the secret has the keys of all addresses, also of later ones.

**Vectors.** `addresskey/testdata/address-key-v1.json` is the contract for other languages: the
HKDF output (`sign`, `encrypt`), fingerprints, whole public and secret keys, the member, and
addresses that must be refused. One address has a v4 seed that starts with a zero byte. The
checksums of the first three were made earlier by another program with go-crypto; they cover the secret
packets, written with a five-byte length. `go test ./addresskey -run TestVectors -update`
only fills in what is missing and never replaces a value.
