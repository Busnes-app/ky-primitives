// Package iphash computes ephemeral, keyed hashes of client IP addresses using an
// in-memory key that rotates automatically every 24 hours.
//
// Callers use it wherever short-term IP correlation is needed (rate limits, lockouts,
// brute-force alerts, failure audit rows) without ever logging or persisting raw client
// IP addresses. The key is never exported, serialized, or written to disk; once rotated
// or the process restarts, prior hashes cannot be linked to new requests or inverted.
package iphash

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRotation is the default key lifetime before automatic rotation.
	DefaultRotation = 24 * time.Hour

	// Prefix marks every non-empty output token so hashed IPs are unambiguous in logs
	// and audit rows.
	Prefix = "iph_"

	keyBytes       = 32
	digestBytes    = 8 // 64 bits -> 16 lowercase hex chars after Prefix
	domainAddr     = "ky-iphash/v1/addr\x00"
	domainIPBucket = "ky-iphash/v1/bucket\x00"
)

// Config configures a Hasher. Zero values use safe defaults.
type Config struct {
	// Rotation is how long a random key is used before being zeroed and replaced.
	// Values <= 0 default to DefaultRotation (24h).
	Rotation time.Duration

	// Now supplies the current clock for rotation checks. Nil defaults to time.Now.
	Now func() time.Time
}

// Hasher maps IP addresses to ephemeral keyed tokens using an in-memory HMAC-SHA256
// key that rotates automatically. A Hasher is safe for concurrent use.
type Hasher struct {
	mu        sync.RWMutex
	key       [keyBytes]byte
	rotatedAt time.Time
	rotation  time.Duration
	now       func() time.Time
}

// New returns a Hasher with the default 24-hour key rotation and a fresh CSPRNG key.
func New() *Hasher {
	return NewWithConfig(Config{})
}

// NewWithConfig returns a Hasher using cfg and a fresh CSPRNG key.
func NewWithConfig(cfg Config) *Hasher {
	rot := cfg.Rotation
	if rot <= 0 {
		rot = DefaultRotation
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	h := &Hasher{
		rotation: rot,
		now:      nowFn,
	}
	h.rotateLocked(nowFn())
	return h
}

// Hash returns an ephemeral keyed token ("iph_<16 hex>") for the canonical IP address
// parsed from raw (accepting plain IPs or host:port strings, unmapping IPv4-in-IPv6
// addresses, and stripping IPv6 zone IDs). Invalid or empty inputs return "".
func (h *Hasher) Hash(raw string) string {
	addr, ok := parseAddr(raw)
	if !ok {
		return ""
	}
	return h.mac(domainAddr, addr.AsSlice())
}

// HashBucket returns an ephemeral keyed token ("iph_<16 hex>") for the abuse-bucketing
// address of raw: exact IPv4 address, or the masked /64 prefix for IPv6 addresses.
// Uses a distinct HMAC domain from Hash so exact-address and bucket tokens never collide.
// Invalid or empty inputs return "".
func (h *Hasher) HashBucket(raw string) string {
	addr, ok := parseAddr(raw)
	if !ok {
		return ""
	}
	if addr.Is6() {
		addr = netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return h.mac(domainIPBucket, addr.AsSlice())
}

// Rotate immediately zeroes the current key and generates a fresh random key.
func (h *Hasher) Rotate() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.rotateLocked(h.now())
}

func (h *Hasher) mac(domain string, payload []byte) string {
	key := h.currentKey()
	defer clear(key[:])

	m := hmac.New(sha256.New, key[:])
	m.Write([]byte(domain))
	m.Write(payload)
	var sum [sha256.Size]byte
	m.Sum(sum[:0])

	var out [len(Prefix) + digestBytes*2]byte
	copy(out[:len(Prefix)], Prefix)
	hex.Encode(out[len(Prefix):], sum[:digestBytes])
	return string(out[:])
}

func (h *Hasher) currentKey() [keyBytes]byte {
	now := h.now()

	h.mu.RLock()
	if !h.expiredLocked(now) {
		k := h.key
		h.mu.RUnlock()
		return k
	}
	h.mu.RUnlock()

	h.mu.Lock()
	defer h.mu.Unlock()
	// Re-check after upgrading to write lock in case another goroutine already rotated.
	now = h.now()
	if h.expiredLocked(now) {
		h.rotateLocked(now)
	}
	return h.key
}

func (h *Hasher) expiredLocked(now time.Time) bool {
	if h.rotatedAt.IsZero() {
		return true
	}
	return now.Before(h.rotatedAt) || now.Sub(h.rotatedAt) >= h.rotation
}

func (h *Hasher) rotateLocked(now time.Time) {
	clear(h.key[:])
	if _, err := rand.Read(h.key[:]); err != nil {
		panic("iphash: crypto/rand failed: " + err.Error())
	}
	h.rotatedAt = now
}

func parseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		ap, err2 := netip.ParseAddrPort(s)
		if err2 != nil {
			return netip.Addr{}, false
		}
		addr = ap.Addr()
	}
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr, true
}
