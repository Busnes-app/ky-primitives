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
// key that rotates automatically on a timer (even while idle) as well as on access
// if the clock advances past the rotation window. A Hasher is safe for concurrent use.
// Call Close when the Hasher is no longer needed to stop the rotation timer and zero
// the key in memory.
type Hasher struct {
	mu        sync.RWMutex
	key       [keyBytes]byte
	rotatedAt time.Time
	rotation  time.Duration
	now       func() time.Time
	afterFunc func(time.Duration, func()) func() bool
	stopTimer func() bool
	gen       uint64
	closed    bool
}

// New returns a Hasher with the default 24-hour key rotation and a fresh CSPRNG key.
// Call Close when the Hasher is no longer needed.
func New() *Hasher {
	return NewWithConfig(Config{})
}

// NewWithConfig returns a Hasher using cfg and a fresh CSPRNG key.
// Call Close when the Hasher is no longer needed.
func NewWithConfig(cfg Config) *Hasher {
	return newWithAfterFunc(cfg, defaultAfterFunc)
}

func defaultAfterFunc(d time.Duration, fn func()) func() bool {
	t := time.AfterFunc(d, fn)
	return t.Stop
}

func newWithAfterFunc(cfg Config, afterFunc func(time.Duration, func()) func() bool) *Hasher {
	rot := cfg.Rotation
	if rot <= 0 {
		rot = DefaultRotation
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if afterFunc == nil {
		afterFunc = defaultAfterFunc
	}
	h := &Hasher{
		rotation:  rot,
		now:       nowFn,
		afterFunc: afterFunc,
	}
	h.mu.Lock()
	h.rotateLocked(nowFn())
	h.mu.Unlock()
	return h
}

// Hash returns an ephemeral keyed token ("iph_<16 hex>") for the canonical IP address
// parsed from raw (accepting plain IPs or host:port strings, unmapping IPv4-in-IPv6
// addresses, and stripping IPv6 zone IDs). Invalid, empty, or post-Close calls return "".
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
// Invalid, empty, or post-Close calls return "".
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

// Rotate immediately zeroes the current key, generates a fresh random key, and resets
// the rotation timer. Rotate is a no-op after Close.
func (h *Hasher) Rotate() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.rotateLocked(h.now())
}

// Close cancels the background rotation timer and zeroes the in-memory key.
// Subsequent Hash and HashBucket calls return "". Close is safe to call multiple times.
func (h *Hasher) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	h.gen++
	if h.stopTimer != nil {
		h.stopTimer()
		h.stopTimer = nil
	}
	clear(h.key[:])
	h.rotatedAt = time.Time{}
}

func (h *Hasher) mac(domain string, payload []byte) string {
	key, ok := h.currentKey()
	if !ok {
		return ""
	}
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

func (h *Hasher) currentKey() ([keyBytes]byte, bool) {
	now := h.now()

	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return [keyBytes]byte{}, false
	}
	if !h.expiredLocked(now) {
		k := h.key
		h.mu.RUnlock()
		return k, true
	}
	h.mu.RUnlock()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return [keyBytes]byte{}, false
	}
	// Re-check after upgrading to write lock in case the timer or another goroutine rotated.
	now = h.now()
	if h.expiredLocked(now) {
		h.rotateLocked(now)
	}
	return h.key, true
}

func (h *Hasher) onTimer(gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.gen != gen {
		return
	}
	h.rotateLocked(h.now())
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
	h.gen++
	if h.stopTimer != nil {
		h.stopTimer()
		h.stopTimer = nil
	}
	if !h.closed && h.afterFunc != nil {
		gen := h.gen
		h.stopTimer = h.afterFunc(h.rotation, func() {
			h.onTimer(gen)
		})
	}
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
