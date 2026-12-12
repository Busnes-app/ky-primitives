package iphash

import (
	"regexp"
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
	defer h.Close()

	v4 := h.Hash("203.0.113.42")
	if !tokenPattern.MatchString(v4) {
		t.Fatalf("Hash(v4) = %q, want pattern %s", v4, tokenPattern)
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
	defer h.Close()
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
	defer h.Close()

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
	defer h.Close()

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

type fakeScheduledTimer struct {
	delay   time.Duration
	fn      func()
	stopped bool
}

func TestIdleRotationWithoutTrafficAndCloseZeroesKey(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	var timers []*fakeScheduledTimer
	fakeAfter := func(d time.Duration, fn func()) func() bool {
		mu.Lock()
		ft := &fakeScheduledTimer{delay: d, fn: fn}
		timers = append(timers, ft)
		mu.Unlock()
		return func() bool {
			mu.Lock()
			defer mu.Unlock()
			wasActive := !ft.stopped
			ft.stopped = true
			return wasActive
		}
	}

	h := newWithAfterFunc(Config{Rotation: DefaultRotation, Now: clock}, fakeAfter)

	h.mu.RLock()
	initialKey := h.key
	h.mu.RUnlock()

	mu.Lock()
	if len(timers) != 1 || timers[0].delay != DefaultRotation {
		mu.Unlock()
		t.Fatalf("scheduled timers = %d, want 1 with delay %v", len(timers), DefaultRotation)
	}
	firstTimer := timers[0]
	now = now.Add(DefaultRotation)
	mu.Unlock()

	// Fire the scheduled timer without calling Hash or HashBucket.
	firstTimer.fn()

	h.mu.RLock()
	rotatedKey := h.key
	h.mu.RUnlock()
	if rotatedKey == initialKey {
		t.Fatal("idle hasher retained expired key after rotation timer fired")
	}

	mu.Lock()
	if len(timers) != 2 || timers[1].delay != DefaultRotation {
		mu.Unlock()
		t.Fatalf("scheduled timers after idle rotation = %d, want 2", len(timers))
	}
	secondTimer := timers[1]
	mu.Unlock()

	// Stale first timer firing late must not rotate again.
	firstTimer.fn()
	h.mu.RLock()
	afterStale := h.key
	h.mu.RUnlock()
	if afterStale != rotatedKey {
		t.Fatal("stale timer callback unexpectedly rotated current key")
	}

	// Close stops the active timer, zeroes the key, and blocks further hashing/rotation.
	h.Close()
	h.Close() // idempotent

	mu.Lock()
	secondStopped := secondTimer.stopped
	mu.Unlock()
	if !secondStopped {
		t.Fatal("Close did not cancel the active rotation timer")
	}

	h.mu.RLock()
	zeroKey := h.key
	h.mu.RUnlock()
	if zeroKey != ([keyBytes]byte{}) {
		t.Fatal("Close did not zero stored key")
	}

	// A racing timer callback arriving after Close must remain a no-op and keep key zeroed.
	secondTimer.fn()
	h.Rotate()
	h.mu.RLock()
	stillZero := h.key
	h.mu.RUnlock()
	if stillZero != ([keyBytes]byte{}) {
		t.Fatal("post-Close timer or Rotate repopulated key")
	}
	if got := h.Hash("203.0.113.10"); got != "" {
		t.Fatalf("Hash after Close = %q, want empty", got)
	}
	if got := h.HashBucket("203.0.113.10"); got != "" {
		t.Fatalf("HashBucket after Close = %q, want empty", got)
	}
}

func TestRealTimerRotatesIdleHasher(t *testing.T) {
	h := NewWithConfig(Config{Rotation: 15 * time.Millisecond})
	defer h.Close()

	h.mu.RLock()
	initial := h.key
	h.mu.RUnlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.RLock()
		cur := h.key
		h.mu.RUnlock()
		if cur != initial {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("real rotation timer did not replace idle key within deadline")
}

func TestSeparateHashersHaveIndependentKeys(t *testing.T) {
	h1 := New()
	defer h1.Close()
	h2 := New()
	defer h2.Close()
	if h1.Hash("203.0.113.5") == h2.Hash("203.0.113.5") {
		t.Fatal("two independent Hashers produced the same hash")
	}
}

func TestConcurrentHashAndRotate(t *testing.T) {
	h := New()
	defer h.Close()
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
