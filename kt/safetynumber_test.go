package kt_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Busnes-app/ky-primitives/kt"
)

type safetyVectors struct {
	Domain  string
	Numbers []struct {
		Note, App, A, B, Digest, Digits, QR string
	}
	Invalid []struct{ Note, App, A, B string }
	QR      struct {
		App, A, B string
		Cases     []struct{ Note, QR, Result string }
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSafetyNumberVectors(t *testing.T) {
	var v safetyVectors
	b, err := os.ReadFile("testdata/safety-number.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Domain != kt.SafetyDomain || len(v.Numbers) != 6 || len(v.Invalid) != 8 || len(v.QR.Cases) != 16 {
		t.Fatal("incomplete safety-number vectors")
	}
	seen := map[string]bool{}
	for _, c := range v.Numbers {
		a, b := unhex(t, c.A), unhex(t, c.B)
		for _, pair := range [][2][]byte{{a, b}, {b, a}} { // swapped users
			s, err := kt.SafetyNumber(c.App, pair[0], pair[1])
			if err != nil {
				t.Fatalf("%s: %v", c.Note, err)
			}
			if hex.EncodeToString(s.Digest[:]) != c.Digest || s.Digits() != c.Digits || s.QR() != c.QR {
				t.Fatalf("%s: got %x %q %q", c.Note, s.Digest, s.Digits(), s.QR())
			}
			if err := s.VerifyQR(c.QR); err != nil {
				t.Fatalf("%s: own QR: %v", c.Note, err)
			}
		}
		if seen[c.Digest] {
			t.Fatalf("%s: digest repeats across vectors", c.Note)
		}
		seen[c.Digest] = true
	}
	for _, c := range v.Invalid {
		if _, err := kt.SafetyNumber(c.App, unhex(t, c.A), unhex(t, c.B)); !errors.Is(err, kt.ErrSafetyInput) {
			t.Fatalf("%s: %v", c.Note, err)
		}
	}
	s, err := kt.SafetyNumber(v.QR.App, unhex(t, v.QR.A), unhex(t, v.QR.B))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]error{"ok": nil, "mismatch": kt.ErrSafetyMismatch, "malformed": kt.ErrSafetyQR}
	for _, c := range v.QR.Cases {
		w, ok := want[c.Result]
		if !ok {
			t.Fatalf("%s: unknown result %q", c.Note, c.Result)
		}
		if err := s.VerifyQR(c.QR); err != w {
			t.Fatalf("%s: got %v, want %v", c.Note, err, w)
		}
	}
	// A zero Safety never matches, even a QR of its own all-zero digest.
	if err := (kt.Safety{}).VerifyQR(kt.SafetyDomain + ":kymessages:" + hex.EncodeToString(make([]byte, 32))); err != kt.ErrSafetyMismatch {
		t.Fatalf("zero Safety: %v", err)
	}
}
