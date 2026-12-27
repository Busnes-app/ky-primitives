//go:build go1.27

package addresskey_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/Busnes-app/ky-primitives/addresskey"
)

type form struct {
	name  string
	make  func(secret []byte, address string) (*addresskey.Key, error)
	check func(certificate []byte, address string) (*addresskey.Key, error)
}

var forms = []form{{"v4", addresskey.V4, addresskey.CheckV4}, {"v6", addresskey.V6, addresskey.CheckV6}}

func TestCheckAcceptsEveryVector(t *testing.T) {
	for _, a := range load(t).Addresses {
		for i, v := range []keyVector{a.V4, a.V6} {
			k, err := forms[i].check(unhex(t, v.Certificate), a.Address)
			if err != nil {
				t.Fatalf("%s of %s: %v", forms[i].name, a.Address, err)
			}
			check(t, "fingerprint", up(k.Fingerprint), v.Fingerprint)
			check(t, "subkey", up(k.Subkey), v.SubkeyFingerprint)
			check(t, "certificate", hex.EncodeToString(k.Certificate), v.Certificate)
			if k.Private != nil {
				t.Error("a check returned a private key")
			}
		}
	}
}

// The numbers of a v4 signature lose their leading zeros, so many certificates are checked.
func TestCheckAcceptsWhatIsMade(t *testing.T) {
	for i := range 700 {
		for _, f := range forms {
			if f.name == "v6" && i >= 20 {
				continue
			}
			secret := bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 16)
			k, err := f.make(secret, "a@example.test")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.check(k.Certificate, "A@example.test"); err != nil {
				t.Fatalf("%s %d: %v", f.name, i, err)
			}
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	const address = "quiet.otter@example.test"
	secret, other := make([]byte, 32), bytes.Repeat([]byte{7}, 32)
	for i, f := range forms {
		k, err := f.make(secret, address)
		if err != nil {
			t.Fatal(err)
		}
		o, err := f.make(other, address)
		if err != nil {
			t.Fatal(err)
		}
		refused := func(what string, certificate []byte, address string) {
			t.Helper()
			if _, err := f.check(certificate, address); !errors.Is(err, addresskey.ErrCertificate) {
				t.Errorf("%s: %s: %v", f.name, what, err)
			}
		}
		refused("another address", k.Certificate, "quiet.otter2@example.test")
		refused("nothing", nil, address)
		refused("the private key", k.Private, address)
		refused("a byte less", k.Certificate[:len(k.Certificate)-1], address)
		refused("a byte more", append(slices.Clone(k.Certificate), 0), address)
		refused("twice", append(slices.Clone(k.Certificate), k.Certificate...), address)
		if _, err := forms[1-i].check(k.Certificate, address); !errors.Is(err, addresskey.ErrCertificate) {
			t.Errorf("%s as the other version: %v", f.name, err)
		}
		if _, err := f.check(k.Certificate, "not an address"); !errors.Is(err, addresskey.ErrAddress) {
			t.Errorf("%s: a wrong address: %v", f.name, err)
		}
		// A subkey and its binding from somebody else's certificate, together and alone.
		a, b := packets(t, k.Certificate), packets(t, o.Certificate)
		n := len(a)
		refused("another's subkey", slices.Concat(slices.Concat(a[:n-2]...), b[n-2], b[n-1]), address)
		refused("another's subkey under this binding", slices.Concat(slices.Concat(a[:n-2]...), b[n-2], a[n-1]), address)
		refused("no subkey", slices.Concat(a[:n-2]...), address)
		refused("a second subkey", slices.Concat(slices.Concat(a...), a[n-2], a[n-1]), address)
	}
}

// One changed bit anywhere, and one missing end anywhere, is refused and never a panic.
func TestCheckRefusesEveryChange(t *testing.T) {
	const address = "a@example.test"
	for _, f := range forms {
		k, err := f.make(make([]byte, 32), address)
		if err != nil {
			t.Fatal(err)
		}
		step := 1
		if f.name == "v6" {
			step = 7 // each costs up to three ML-DSA checks
		}
		for i := 0; i < len(k.Certificate); i += step {
			changed := slices.Clone(k.Certificate)
			changed[i] ^= 1 << (i % 8)
			if _, err := f.check(changed, address); !errors.Is(err, addresskey.ErrCertificate) {
				t.Fatalf("%s: byte %d changed: %v", f.name, i, err)
			}
			if _, err := f.check(k.Certificate[:i], address); !errors.Is(err, addresskey.ErrCertificate) {
				t.Fatalf("%s: cut at %d: %v", f.name, i, err)
			}
		}
	}
}

func FuzzCheck(f *testing.F) {
	for _, form := range forms {
		k, err := form.make(make([]byte, 32), "a@example.test")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(k.Certificate)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, form := range forms {
			if k, err := form.check(b, "a@example.test"); err == nil && !bytes.Equal(k.Certificate, b) {
				t.Error("accepted other bytes than it returned")
			}
		}
	})
}
