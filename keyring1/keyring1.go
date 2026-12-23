// Package keyring1 seals and opens the keyring/1 envelope: a secret of one app, wrapped
// under the 32-byte subkey KyIdentity's keyring hands that app for one user.
//
// The format is the one ky-ui's src/keyring.js writes (sealEnvelope, openEnvelope):
//
//	info     = app "/keyring-wrap/v1" 0x00 org_id 0x00 user_id 0x00 purpose 0x00 key_version
//	wrap key = HKDF-SHA-256(ikm = subkey, salt = 32 zero bytes, info, 32 bytes)
//	envelope = 0x01 ‖ key_version (4 bytes, big endian) ‖ nonce (12) ‖ ciphertext ‖ tag (16)
//
// The cipher is AES-256-GCM with a random nonce and info as the additional data; key_version
// in info is decimal text. Nothing is negotiated. Every value in Context is authenticated,
// so an envelope opens only for the app, organisation, user, purpose and key version it was
// sealed for. It carries no date and no counter: an older envelope of the same Context opens
// too, and noticing that is the caller's job.
package keyring1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// SubkeyBytes is the length of the subkey KyIdentity delivers.
	SubkeyBytes = 32
	// Overhead is how much longer an envelope is than its plaintext.
	Overhead = headerBytes + nonceBytes + tagBytes
	// MaxPlaintextBytes bounds what Seal takes and Open returns. The largest secret an app
	// wraps today is a mail keyring of some ten thousand bytes. keyring.js has no such limit.
	MaxPlaintextBytes = 1 << 20
	// MaxFieldBytes bounds each text field of a Context. keyring.js has no such limit.
	MaxFieldBytes = 1 << 10
	// MaxKeyVersion is the highest key version, as in keyring.js.
	MaxKeyVersion = math.MaxInt32
)

const (
	version     = 0x01
	headerBytes = 1 + 4
	nonceBytes  = 12
	tagBytes    = 16
)

// No error carries any input: not a key, a plaintext or an identifier.
var (
	// ErrSubkey reports a subkey that is not SubkeyBytes long.
	ErrSubkey = errors.New("keyring1: subkey must be 32 bytes")
	// ErrContext reports a Context no envelope can be made for: an empty or over-long field,
	// a 0x00, invalid UTF-8, a key version outside [1, MaxKeyVersion], or a purpose that is
	// reserved for derived secrets.
	ErrContext = errors.New("keyring1: invalid context")
	// ErrTooLarge reports a plaintext, or an envelope of one, above MaxPlaintextBytes.
	ErrTooLarge = errors.New("keyring1: input too large")
	// ErrFormat reports bytes that are not a keyring/1 envelope: too short, or another version byte.
	ErrFormat = errors.New("keyring1: not a keyring/1 envelope")
	// ErrKeyVersion reports an envelope whose header names another key version than the Context.
	ErrKeyVersion = errors.New("keyring1: envelope is for another key version")
	// ErrOpen reports an envelope that does not authenticate: another subkey, app, organisation,
	// user or purpose, or changed bytes. Which one is not said.
	ErrOpen = errors.New("keyring1: envelope does not open")
)

// Context names what an envelope is for. OrgID and UserID are KyIdentity's org_id and sub,
// never an app's own database IDs.
type Context struct {
	App        string // "kydrive", "kynotes", "kypost", ...
	OrgID      string
	UserID     string
	Purpose    string // "recovery", "identity", ...
	KeyVersion int
}

func (c Context) info() (string, error) {
	// Chat's derived secrets use the same HKDF info as an envelope key (keyring.js deriveSecret).
	// An envelope under one of these purposes could be read by whoever holds that secret.
	if c.Purpose == "master" || c.Purpose == "backup" || c.KeyVersion < 1 || c.KeyVersion > MaxKeyVersion {
		return "", ErrContext
	}
	for _, f := range []string{c.App, c.OrgID, c.UserID, c.Purpose} {
		if f == "" || len(f) > MaxFieldBytes || strings.IndexByte(f, 0) >= 0 || !utf8.ValidString(f) {
			return "", ErrContext
		}
	}
	return strings.Join([]string{c.App + "/keyring-wrap/v1", c.OrgID, c.UserID, c.Purpose, strconv.Itoa(c.KeyVersion)}, "\x00"), nil
}

// withWrapKey derives the wrap key, lends it to use and clears it, whatever use returns.
func withWrapKey(subkey []byte, info string, use func(key []byte) error) error {
	key, err := hkdf.Key(sha256.New, subkey, make([]byte, sha256.Size), info, 32)
	if err != nil {
		return err
	}
	defer clear(key)
	return use(key)
}

func newAEAD(subkey []byte, info string) (aead cipher.AEAD, err error) {
	err = withWrapKey(subkey, info, func(key []byte) error {
		block, err := aes.NewCipher(key)
		if err != nil {
			return err
		}
		aead, err = cipher.NewGCMWithRandomNonce(block)
		return err
	})
	return aead, err
}

// Seal wraps plaintext for ctx under subkey. The nonce is random. Seal at most 2^32 envelopes for
// one subkey and context: beyond that a repeated nonce is no longer negligible, and it would break
// the encryption. The caller keeps and clears subkey and plaintext.
func Seal(subkey []byte, ctx Context, plaintext []byte) ([]byte, error) {
	info, err := check(subkey, ctx)
	if err != nil {
		return nil, err
	}
	if len(plaintext) > MaxPlaintextBytes {
		return nil, ErrTooLarge
	}
	aead, err := newAEAD(subkey, info)
	if err != nil {
		return nil, err
	}
	out := make([]byte, headerBytes, len(plaintext)+Overhead)
	out[0] = version
	binary.BigEndian.PutUint32(out[1:], uint32(ctx.KeyVersion))
	return aead.Seal(out, nil, plaintext, []byte(info)), nil // appends nonce, ciphertext and tag
}

// Open returns the plaintext of an envelope sealed for exactly ctx under subkey, or an error
// and no bytes. The result is a new buffer, which the caller clears after use.
func Open(subkey []byte, ctx Context, envelope []byte) ([]byte, error) {
	info, err := check(subkey, ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case len(envelope) > MaxPlaintextBytes+Overhead:
		return nil, ErrTooLarge
	case len(envelope) < Overhead || envelope[0] != version:
		return nil, ErrFormat
	case binary.BigEndian.Uint32(envelope[1:]) != uint32(ctx.KeyVersion):
		return nil, ErrKeyVersion
	}
	aead, err := newAEAD(subkey, info)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, envelope[headerBytes:], []byte(info))
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

func check(subkey []byte, ctx Context) (info string, err error) {
	if len(subkey) != SubkeyBytes {
		return "", ErrSubkey
	}
	return ctx.info()
}
