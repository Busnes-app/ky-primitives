package iphash

import (
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var tokenPattern = regexp.MustCompile(`^iph_[0-9a-f]{16}$`)

func TestHashCanonicalAndStableWithinWindow(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	h := NewWithConfig(Config{
		Rotation: DefaultRotation,
		Now:      func() time.Time { return now },
	})

	v4 := h.Hash("203.0.113.42")
	if !tokenPattern.MatchString(v4) {
		t.Fatalf("Hash(v4) = %q, want pattern %s", v4, tokenPattern)
	}
	if strings.Contains(v4, "203") || strings.Contains(v4, "113") {
		t.Fatalf("Hash(v4) leaked raw IP: %q", v4)
	}

	// Host:port, surrounding whitespace, and IPv4-mapped IPv6 must all hash identically.
	for _, variant := range []string{
		" 203.0.113.42 ",
		"203.0.113.42:54321",
		"::ffff:203.0.113.42",
		"[::ffff:203.0.113.42]:443",
	} {
		if got := h.Hash(variant); got != v4 {
			t.Errorf("Hash(%q) = %q, want %q", variant, got, v4)
		}
	}

	// IPv6 canonicalization: expanded, compressed, zone, and bracketed port match.
	v6 := h.Hash("2001:db8::1")
	if !tokenPattern.MatchString(v6) {
		t.Fatalf("Hash(v6) = %q, want pattern %s", v6, tokenPattern)
	}
	for _, variant := range []string{
		"2001:0db8:0000:0000:0000:0000:0000:0001",
		"2001:db8::1%eth0",
		"[2001:db8::1]:8443",
	} {
		if got := h.Hash(variant); got != v6 {
			t.Errorf("Hash(%q) = %q, want %q", variant, got, v6)
		}
	}

	if v4 == v6 {
		t.Fatalf("distinct IPs produced identical hash %q", v4)
	}
	if other := h.Hash("203.0.113.43"); other == v4 {
		t.Fatalf("adjacent IPv4s produced identical hash %q", v4)
	}
}

func TestHashRejectsInvalidInputs(t *testing.T) {
	h := New()
	for _, bad := range []string{
		"",
		"   ",
		"not-an-ip",
		"user@example.com",
		"203.0.113.42/24",
		"203.0.113.999",
		"example.com:443",
	} {
		if got := h.Hash(bad); got != "" {
			t.Errorf("Hash(%q) = %q, want empty", bad, got)
		}
		if got := h.HashBucket(bad); got != "" {
			t.Errorf("HashBucket(%q) = %q, want empty", bad, got)
		}
	}
}

func TestHashBucketGroupsIPv6Slash64AndSeparatesDomain(t *testing.T) {
	h := New()

	// Two addresses in the same /64 must share a bucket hash.
	a := h.HashBucket("2001:db8:abcd:1234::1")
	b := h.HashBucket("2001:db8:abcd:1234:ffff:eeee:dddd:cccc")
	if !tokenPattern.MatchString(a) {
		t.Fatalf("HashBucket = %q, want %s", a, tokenPattern)
	}
	if a != b {
		t.Errorf("same /64 bucket mismatch: %q != %q", a, b)
	}

	// A different /64 must hash differently.
	c := h.HashBucket("2001:db8:abcd:1235::1")
	if a == c {
		t.Errorf("different /64 prefixes collided: %q", a)
	}

	// Domain separation: Hash and HashBucket of the same IP must differ.
	v4 := "198.51.100.7"
	if h.Hash(v4) == h.HashBucket(v4) {
		t.Errorf("Hash and HashBucket collided on %s: %q", v4, h.Hash(v4))
	}
	if h.Hash("2001:db8:abcd:1234::") == a {
		t.Errorf("Hash and HashBucket collided on /64 network address")
	}
}

func TestRotationAfter24HoursAndManualRotate(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	h := NewWithConfig(Config{Rotation: DefaultRotation, Now: clock})

	before := h.Hash("203.0.113.10")

	// Still inside the 24-hour window.
	mu.Lock()
	now = now.Add(23*time.Hour + 59*time.Minute)
	mu.Unlock()
	if got := h.Hash("203.0.113.10"); got != before {
		t.Fatalf("hash rotated early: got %q, want %q", got, before)
	}

	// Crossing 24 hours triggers automatic rotation.
	mu.Lock()
	now = now.Add(time.Minute)
	mu.Unlock()
	after := h.Hash("203.0.113.10")
	if after == before {
		t.Fatalf("hash did not rotate at 24h boundary: %q", after)
	}

	// Manual Rotate() changes the key immediately.
	h.Rotate()
	manual := h.Hash("203.0.113.10")
	if manual == after {
		t.Fatalf("manual Rotate did not change hash: %q", manual)
	}

	// Clock moving backwards also rotates rather than extending a key indefinitely.
	mu.Lock()
	now = now.Add(-1 * time.Hour)
	mu.Unlock()
	if back := h.Hash("203.0.113.10"); back == manual {
		t.Fatalf("backward clock jump did not rotate key: %q", back)
	}
}

func TestSeparateHashersHaveIndependentKeys(t *testing.T) {
	h1 := New()
	h2 := New()
	if h1.Hash("203.0.113.5") == h2.Hash("203.0.113.5") {
		t.Fatal("two independent Hashers produced the same hash")
	}
}

func TestConcurrentHashAndRotate(t *testing.T) {
	h := New()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := range 200 {
				got := h.Hash("203.0.113.9")
				if !tokenPattern.MatchString(got) {
					t.Errorf("bad token: %q", got)
					return
				}
				gotB := h.HashBucket("2001:db8:1:2::3")
				if !tokenPattern.MatchString(gotB) {
					t.Errorf("bad bucket token: %q", gotB)
					return
				}
				if worker == 0 && j%25 == 0 {
					h.Rotate()
				}
			}
		}(i)
	}
	wg.Wait()
}
