package kt

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
)

// SafetyDomain versions the safety-number encoding. A change needs a new version.
const SafetyDomain = "ky-kt/safety-number/v1"

// safetyApps are the only app labels; each app's numbers differ for the same keys.
var safetyApps = map[string]bool{"kymessages": true, "kynotes": true, "kydrive": true, "kypost": true}

var (
	ErrSafetyInput    = errors.New("kt: safety number needs a known app and two distinct 32-byte fingerprints")
	ErrSafetyQR       = errors.New("kt: malformed safety-number QR")
	ErrSafetyMismatch = errors.New("kt: safety number does not match this contact")
)

// Safety is the safety number for one pair of account fingerprints in one app.
type Safety struct {
	App    string
	Digest [32]byte
}

// SafetyNumber hashes two 32-byte account fingerprints, in either order, as
// SHA-256(SafetyDomain ‖ 0x00 ‖ app ‖ 0x00 ‖ min(a,b) ‖ max(a,b)).
// Both users get the same number; equal fingerprints are refused.
func SafetyNumber(app string, a, b []byte) (Safety, error) {
	if !safetyApps[app] || len(a) != 32 || len(b) != 32 || bytes.Equal(a, b) {
		return Safety{}, ErrSafetyInput
	}
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	h := sha256.New()
	h.Write([]byte(SafetyDomain + "\x00" + app + "\x00"))
	h.Write(a)
	h.Write(b)
	s := Safety{App: app}
	h.Sum(s.Digest[:0])
	return s, nil
}

var tenTo60 = new(big.Int).Exp(big.NewInt(10), big.NewInt(60), nil)

// Digits is the digest as a big-endian integer mod 10^60: sixty digits,
// leading zeros kept, in twelve space-separated groups of five.
func (s Safety) Digits() string {
	n := new(big.Int).Mod(new(big.Int).SetBytes(s.Digest[:]), tenTo60).String()
	n = strings.Repeat("0", 60-len(n)) + n
	var g []string
	for i := 0; i < 60; i += 5 {
		g = append(g, n[i:i+5])
	}
	return strings.Join(g, " ")
}

// QR is the canonical offline QR text: SafetyDomain:app:lowercase-hex digest.
func (s Safety) QR() string {
	return SafetyDomain + ":" + s.App + ":" + hex.EncodeToString(s.Digest[:])
}

// VerifyQR checks scanned text against this number, computed from the local
// contact's pinned fingerprints. It reads nothing else from the QR: no URL,
// key or peer identifier. ErrSafetyQR means unreadable; ErrSafetyMismatch
// means a well-formed code for another contact, app or key.
func (s Safety) VerifyQR(qr string) error {
	parts := strings.Split(qr, ":")
	if len(parts) != 3 || parts[0] != SafetyDomain || !safetyApps[parts[1]] || len(parts[2]) != 64 {
		return ErrSafetyQR
	}
	got, err := hex.DecodeString(parts[2])
	if err != nil || hex.EncodeToString(got) != parts[2] {
		return ErrSafetyQR
	}
	if parts[1] != s.App || subtle.ConstantTimeCompare(got, s.Digest[:]) != 1 {
		return ErrSafetyMismatch
	}
	return nil
}
