package ssoroute

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"
)

// LoopWindow is how long an automatic redirect suppresses further attempts.
const LoopWindow = time.Minute

const markerSize = 8 + sha256.Size

// NewLoopMarker creates a short-lived cookie value. Use a secret, randomly
// generated key of at least 32 bytes, shared by replicas of this app only.
// A marker is not a session credential or a substitute for OIDC state.
func NewLoopMarker(key []byte, now time.Time) (string, error) {
	if len(key) < sha256.Size {
		return "", errors.New("ssoroute: loop marker key must be at least 32 bytes")
	}
	var data [markerSize]byte
	binary.BigEndian.PutUint64(data[:8], uint64(now.UnixNano()))
	copy(data[8:], markerMAC(key, data[:8]))
	return base64.RawURLEncoding.EncodeToString(data[:]), nil
}

// ShouldAutoRedirect permits an automatic redirect only if the callback did not
// fail and the marker is absent or authentic and expired. A replay within the
// window still suppresses redirects; a corrupt or future marker fails closed.
func ShouldAutoRedirect(key []byte, marker string, now time.Time, callbackFailed bool) bool {
	if callbackFailed || len(key) < sha256.Size {
		return false
	}
	if marker == "" {
		return true
	}
	if len(marker) != base64.RawURLEncoding.EncodedLen(markerSize) {
		return false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(marker)
	if err != nil || len(data) != markerSize || !hmac.Equal(data[8:], markerMAC(key, data[:8])) {
		return false
	}
	issued := time.Unix(0, int64(binary.BigEndian.Uint64(data[:8])))
	return !now.Before(issued.Add(LoopWindow))
}

func markerMAC(key, issued []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("ssoroute/loop/v1\x00"))
	_, _ = mac.Write(issued)
	return mac.Sum(nil)
}
