package ssoroute

import (
	"bytes"
	"testing"
	"time"
)

func TestLoopGuard(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	now := time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC)
	marker, err := NewLoopMarker(key, now)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := NewLoopMarker(key[:31], now); err == nil || value != "" {
		t.Fatal("accepted a short key")
	}
	tampered := []byte(marker)
	tampered[20] = 'a'
	if tampered[20] == marker[20] {
		tampered[20] = 'b'
	}
	for _, tc := range []struct {
		name, marker string
		key          []byte
		elapsed      time.Duration
		failed, want bool
	}{
		{"no marker", "", key, 0, false, true},
		{"callback failed", "", key, 0, true, false},
		{"missing key", "", nil, 0, false, false},
		{"recent redirect", marker, key, time.Second, false, false},
		{"replayed marker", marker, key, 2 * time.Second, false, false},
		{"just before expiry", marker, key, LoopWindow - 1, false, false},
		{"expired", marker, key, LoopWindow, false, true},
		{"expired with callback failure", marker, key, LoopWindow, true, false},
		{"tampered", string(tampered), key, LoopWindow, false, false},
		{"wrong key", marker, bytes.Repeat([]byte{2}, 32), LoopWindow, false, false},
		{"future", marker, key, -time.Second, false, false},
		{"invalid encoding", marker[:5] + "!" + marker[6:], key, LoopWindow, false, false},
		{"short marker", marker[:10], key, LoopWindow, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldAutoRedirect(tc.key, tc.marker, now.Add(tc.elapsed), tc.failed); got != tc.want {
				t.Errorf("ShouldAutoRedirect = %v; want %v", got, tc.want)
			}
		})
	}
}
