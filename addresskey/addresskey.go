//go:build go1.27

// Package addresskey calculates the OpenPGP keys of one mail address from a 32-byte secret, so
// that an app can hold keys for any number of addresses without storing them. It needs Go 1.27
// (crypto/mldsa).
//
// The calculation is called v1 and is frozen: the same secret and address always give the same
// packets, byte for byte, signatures included. testdata/address-key-v1.json is the contract
// for other languages. Any change is a new version beside this one, never a change of v1,
// because mail encrypted to a key calculated here can only be opened by calculating it again.
//
//	HKDF-SHA-512(key = secret, no salt, info = "kypost-address-key/v1" 0x00 label 0x00 address)
//
//	v4-sign     32       Ed25519 seed of the v4 primary key (algorithm 22)
//	v4-encrypt  32       X25519 secret of the v4 subkey (algorithm 18), as RFC 7748 has it
//	v4-salt     16+16    salt notations of the two v4 signatures
//	v6-sign     32+32    Ed25519 seed, then ML-DSA-65 seed, of the v6 primary key (algorithm 30)
//	v6-encrypt  32+64    X25519 secret, then ML-KEM-768 seed (d, z), of the v6 subkey (algorithm 35)
//	v6-salt     32+32+32 salts of the three v6 signatures
//	member-salt 32+32    salts of the two signatures of Member, with an empty address
//
// Go's own key generation is not used anywhere: how many random bytes a library takes, and in
// which order, may change with every version. The package writes the packets itself (RFC 9580
// and RFC 9980) and takes from the standard library only what standards fix.
//
// Every buffer of its own that held a secret is cleared before a function returns. What the
// standard library copied into its own key values can't be cleared and is left to the garbage
// collector. Key.Private and the secret passed in are the caller's to clear.
package addresskey

import (
	"crypto/hkdf"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"
)

const (
	// Version names this calculation in stored records.
	Version = "v1"
	// SecretBytes is the length of the secret.
	SecretBytes = 32
	// CreatedAt is the creation time of every key and signature, 2026-12-01 00:00:00 UTC. It is
	// a constant and says nothing about the address or its owner.
	CreatedAt = 1796083200
	// MemberUserID is the user ID of the key ring member that carries the secret.
	MemberUserID = "Address keys"

	context = "kypost-address-key/v1"
	// maxAddress is the longest address SMTP can carry (RFC 5321 section 4.5.3.1.3).
	maxAddress = 254
)

var (
	// ErrSecret reports a secret that is not 32 bytes long.
	ErrSecret = errors.New("addresskey: the secret must be 32 bytes")
	// ErrAddress reports an address keys are never calculated for.
	ErrAddress = errors.New("addresskey: not a plain ASCII address")
)

// Key is one calculated OpenPGP key: a primary key that signs only its own certificate, and an
// encryption subkey.
type Key struct {
	// Fingerprint is the primary key's, 20 bytes for v4 and 32 for v6.
	Fingerprint []byte
	// Subkey is the encryption subkey's fingerprint, or nil for Member.
	Subkey []byte
	// Certificate is the public key as binary OpenPGP packets.
	Certificate []byte
	// Private is the same key with its secret parts, not locked, as binary OpenPGP packets.
	Private []byte
}

// Normalize returns the spelling keys are calculated for: A to Z in lower case, byte by byte,
// and nothing else changed. It refuses anything that is not one plain ASCII address, so an
// international domain must already be in its xn-- form.
func Normalize(address string) (string, error) {
	at := strings.IndexByte(address, '@')
	if len(address) > maxAddress || at < 1 || at == len(address)-1 || at != strings.LastIndexByte(address, '@') {
		return "", ErrAddress
	}
	b := []byte(address)
	for i, c := range b {
		switch {
		case c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),:;<>[\]`, c) >= 0:
			return "", ErrAddress
		case 'A' <= c && c <= 'Z':
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b), nil
}

// V4 calculates the address's v4 key: Ed25519 and X25519, for software without RFC 9580.
func V4(secret []byte, address string) (*Key, error) {
	address, err := check(secret, address)
	if err != nil {
		return nil, err
	}
	return v4Key(secret, address)
}

// V6 calculates the address's v6 key: ML-DSA-65+Ed25519 and ML-KEM-768+X25519.
func V6(secret []byte, address string) (*Key, error) {
	address, err := check(secret, address)
	if err != nil {
		return nil, err
	}
	return v6Key(secret, address)
}

// Member returns the key that carries the secret inside a key ring: a v6 Ed25519 key without a
// subkey whose private key is the secret. It never signs or encrypts anything else. Callers
// find it by the fingerprint they stored, never by its form.
func Member(secret []byte) (*Key, error) {
	if len(secret) != SecretBytes {
		return nil, ErrSecret
	}
	return memberKey(secret)
}

func check(secret []byte, address string) (string, error) {
	if len(secret) != SecretBytes {
		return "", ErrSecret
	}
	return Normalize(address)
}

func derive(secret []byte, label, address string, n int) ([]byte, error) {
	b, err := hkdf.Key(sha512.New, secret, nil, context+"\x00"+label+"\x00"+address, n)
	if err != nil {
		return nil, fmt.Errorf("addresskey: %w", err)
	}
	return b, nil
}
