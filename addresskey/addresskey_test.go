//go:build go1.27

package addresskey_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/addresskey"
)

var update = flag.Bool("update", false, "add missing cases to testdata/address-key-v1.json")

const vectorFile = "testdata/address-key-v1.json"

type keyVector struct {
	Sign                string `json:"sign"`
	Encrypt             string `json:"encrypt"`
	Fingerprint         string `json:"fingerprint"`
	SubkeyFingerprint   string `json:"subkeyFingerprint"`
	PrimaryPacketSHA256 string `json:"primaryPacketSHA256,omitempty"`
	SubkeyPacketSHA256  string `json:"subkeyPacketSHA256,omitempty"`
	Certificate         string `json:"certificate"`
	Private             string `json:"private"`
}

type memberVector struct {
	Fingerprint string `json:"fingerprint"`
	Certificate string `json:"certificate"`
	Private     string `json:"private"`
}

type addressVector struct {
	Address    string    `json:"address"`
	Normalized string    `json:"normalized"`
	V4         keyVector `json:"v4"`
	V6         keyVector `json:"v6"`
}

type vectors struct {
	Note      string          `json:"note"`
	Version   string          `json:"version"`
	Created   int64           `json:"created"`
	Secret    string          `json:"secret"`
	Member    memberVector    `json:"member"`
	Addresses []addressVector `json:"addresses"`
	Refused   []string        `json:"refused"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func up(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

// packets splits binary OpenPGP packets into whole packets, headers included.
func packets(t *testing.T, b []byte) (out [][]byte) {
	t.Helper()
	for len(b) > 0 {
		h, n := 2, int(b[1])
		if n >= 192 {
			h, n = 3, (n-192)<<8+int(b[2])+192
		}
		out, b = append(out, b[:h+n]), b[h+n:]
	}
	return out
}

func body(p []byte) []byte {
	if p[1] < 192 {
		return p[2:]
	}
	return p[3:]
}

func check(t *testing.T, name, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %.80s, want %.80s", name, got, want)
	}
}

func checkKey(t *testing.T, k *addresskey.Key, v keyVector) {
	t.Helper()
	check(t, "fingerprint", up(k.Fingerprint), v.Fingerprint)
	check(t, "subkey", up(k.Subkey), v.SubkeyFingerprint)
	check(t, "certificate", hex.EncodeToString(k.Certificate), v.Certificate)
	check(t, "private", hex.EncodeToString(k.Private), v.Private)

	pub, priv := packets(t, k.Certificate), packets(t, k.Private)
	// The first three addresses' checksums were made by another program, with go-crypto, before
	// this package existed. They cover the secret packets with a five-byte length.
	sum := func(p []byte) string {
		b := body(p)
		s := sha256.Sum256(append(binary.BigEndian.AppendUint32([]byte{p[0], 0xff}, uint32(len(b))), b...))
		return hex.EncodeToString(s[:])
	}
	if v.PrimaryPacketSHA256 != "" {
		check(t, "primary packet", sum(priv[0]), v.PrimaryPacketSHA256)
		check(t, "subkey packet", sum(priv[len(priv)-2]), v.SubkeyPacketSHA256)
	}

	// The secret packets hold the HKDF output in the form the documentation gives.
	sign, encrypt := unhex(t, v.Sign), unhex(t, v.Encrypt)
	gotSign := body(priv[0])[len(body(pub[0]))+1:]
	gotEncrypt := body(priv[len(priv)-2])[len(body(pub[len(pub)-2]))+1:]
	if len(k.Fingerprint) == 32 {
		check(t, "v6 primary secret", hex.EncodeToString(gotSign), v.Sign)
		check(t, "v6 subkey secret", hex.EncodeToString(gotEncrypt), v.Encrypt)
		return
	}
	seed := make([]byte, 32)
	copy(seed[32-(len(gotSign)-4):], gotSign[2:len(gotSign)-2])
	check(t, "v4 seed", hex.EncodeToString(seed), hex.EncodeToString(sign))
	encrypt[0] &= 248
	encrypt[31] = encrypt[31]&127 | 64
	for i, c := range encrypt {
		if gotEncrypt[2+31-i] != c {
			t.Fatal("the v4 subkey secret is not the clamped HKDF output in reverse")
		}
	}
}

func TestVectors(t *testing.T) {
	v := load(t)
	secret := unhex(t, v.Secret)
	if *update {
		fill(t, &v, secret)
	}
	if v.Version != addresskey.Version || v.Created != addresskey.CreatedAt {
		t.Fatalf("version %q, created %d", v.Version, v.Created)
	}
	m, err := addresskey.Member(secret)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "member fingerprint", up(m.Fingerprint), v.Member.Fingerprint)
	check(t, "member certificate", hex.EncodeToString(m.Certificate), v.Member.Certificate)
	check(t, "member private", hex.EncodeToString(m.Private), v.Member.Private)
	if m.Subkey != nil || len(packets(t, m.Certificate)) != 4 {
		t.Error("the member has a subkey")
	}
	if len(v.Addresses) < 4 {
		t.Fatalf("only %d addresses", len(v.Addresses))
	}
	for _, a := range v.Addresses {
		t.Run(a.Address, func(t *testing.T) {
			n, err := addresskey.Normalize(a.Address)
			if err != nil {
				t.Fatal(err)
			}
			check(t, "normalized", n, a.Normalized)
			k4, err := addresskey.V4(secret, a.Address)
			if err != nil {
				t.Fatal(err)
			}
			checkKey(t, k4, a.V4)
			k6, err := addresskey.V6(secret, a.Address)
			if err != nil {
				t.Fatal(err)
			}
			checkKey(t, k6, a.V6)
		})
	}
	if len(v.Refused) == 0 {
		t.Fatal("no refused addresses")
	}
	for _, a := range v.Refused {
		if _, err := addresskey.V4(secret, a); !errors.Is(err, addresskey.ErrAddress) {
			t.Errorf("V4(%q) = %v", a, err)
		}
		if _, err := addresskey.V6(secret, a); !errors.Is(err, addresskey.ErrAddress) {
			t.Errorf("V6(%q) = %v", a, err)
		}
	}
}

// fill writes only what a case does not have yet, so a value once published can't be replaced.
func fill(t *testing.T, v *vectors, secret []byte) {
	t.Helper()
	set := func(s *string, b []byte, enc func([]byte) string) {
		if *s == "" {
			*s = enc(b)
		}
	}
	m, err := addresskey.Member(secret)
	if err != nil {
		t.Fatal(err)
	}
	set(&v.Member.Fingerprint, m.Fingerprint, up)
	set(&v.Member.Certificate, m.Certificate, hex.EncodeToString)
	set(&v.Member.Private, m.Private, hex.EncodeToString)
	for i := range v.Addresses {
		a := &v.Addresses[i]
		k4, err := addresskey.V4(secret, a.Address)
		if err != nil {
			t.Fatal(err)
		}
		k6, err := addresskey.V6(secret, a.Address)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []struct {
			k *addresskey.Key
			v *keyVector
		}{{k4, &a.V4}, {k6, &a.V6}} {
			set(&p.v.Fingerprint, p.k.Fingerprint, up)
			set(&p.v.SubkeyFingerprint, p.k.Subkey, up)
			set(&p.v.Certificate, p.k.Certificate, hex.EncodeToString)
			set(&p.v.Private, p.k.Private, hex.EncodeToString)
		}
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorFile, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOneVectorHasALeadingZero(t *testing.T) {
	for _, a := range load(t).Addresses {
		if strings.HasPrefix(a.V4.Sign, "00") {
			return
		}
	}
	t.Error("no v4 seed starts with a zero byte, so number encoding is not covered")
}

func TestSecretLength(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		s := make([]byte, n)
		if _, err := addresskey.V4(s, "a@example.test"); !errors.Is(err, addresskey.ErrSecret) {
			t.Errorf("V4 with %d bytes: %v", n, err)
		}
		if _, err := addresskey.V6(s, "a@example.test"); !errors.Is(err, addresskey.ErrSecret) {
			t.Errorf("V6 with %d bytes: %v", n, err)
		}
		if _, err := addresskey.Member(s); !errors.Is(err, addresskey.ErrSecret) {
			t.Errorf("Member with %d bytes: %v", n, err)
		}
	}
}

// Nothing two addresses, or two secrets, publish may be the same beyond the fixed profile.
func TestKeysAreUnrelated(t *testing.T) {
	a, b := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	seen := map[string]string{}
	for _, c := range []struct {
		secret  []byte
		address string
	}{{a, "a@example.test"}, {a, "b@example.test"}, {b, "a@example.test"}} {
		k4, err := addresskey.V4(c.secret, c.address)
		if err != nil {
			t.Fatal(err)
		}
		k6, err := addresskey.V6(c.secret, c.address)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []*addresskey.Key{k4, k6} {
			for i, p := range packets(t, k.Certificate) {
				if p[0] == 0xc0|13 {
					continue // the address itself
				}
				if by, ok := seen[string(p)]; ok {
					t.Errorf("packet %d of %s is also in %s", i, c.address, by)
				}
				seen[string(p)] = c.address
			}
		}
	}
}
