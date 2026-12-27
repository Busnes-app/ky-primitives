//go:build go1.27

package addresskey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// A certificate may be signed correctly and still hold a key nobody can encrypt to.
func TestCheckRefusesKeysNobodyCanUse(t *testing.T) {
	const address = "a@example.test"
	good, err := V6(make([]byte, 32), address)
	if err != nil {
		t.Fatal(err)
	}
	packets, _ := split(good.Certificate)
	usable, _ := tail(packets[4], 0, v6SubkeyBytes)

	ed := ed25519.NewKeyFromSeed(make([]byte, 32))
	v4 := func(x []byte) []byte {
		s := signer{primary: v4Primary(ed[32:]), alg: algEdDSA, sign: func(digest []byte) ([]byte, error) {
			sig := ed25519.Sign(ed, digest)
			return append(mpi(sig[:32]), mpi(sig[32:])...), nil
		}}
		subkey := v4Subkey(x)
		uid, binding, err := s.v4Certify(address, subkey, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return assemble(s.primary, nil, address, uid, &subkey, binding).Certificate
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	v6 := func(encrypt []byte) []byte {
		s := signer{primary: v6Half(algMLDSA65, join(ed[32:], ml.PublicKey().Bytes()), nil), alg: algMLDSA65, sign: func(digest []byte) ([]byte, error) {
			sig, err := ml.SignDeterministic(digest, &mldsa.Options{})
			return append(ed25519.Sign(ed, digest), sig...), err
		}}
		subkey, salts := v6Half(algMLKEM768, encrypt, nil), make([]byte, 96)
		direct, uid, err := s.v6Certify(address, salts)
		if err != nil {
			t.Fatal(err)
		}
		binding, err := s.v6Bind(subkey, salts)
		if err != nil {
			t.Fatal(err)
		}
		return assemble(s.primary, direct, address, uid, &subkey, binding).Certificate
	}

	zero := make([]byte, 32)
	outOfRange := bytes.Clone(usable)
	outOfRange[32], outOfRange[33] = 0xff, 0xff // a coefficient above the modulus
	highBit := bytes.Clone(usable)
	highBit[31] |= 0x80                                                           // ECDH ignores it
	nine := append(append([]byte{0xf6}, bytes.Repeat([]byte{0xff}, 30)...), 0x7f) // the prime + 9: the base point again
	for _, c := range []struct {
		name  string
		check func([]byte, string) (*Key, error)
		cert  []byte
		want  error
	}{
		{"v4 usable", CheckV4, v4(usable[:32]), nil},
		{"v4 zero point", CheckV4, v4(zero), ErrCertificate},
		{"v4 high bit", CheckV4, v4(highBit[:32]), ErrCertificate},
		{"v4 above the prime", CheckV4, v4(nine), ErrCertificate},
		{"v6 high bit", CheckV6, v6(highBit), ErrCertificate},
		{"v6 above the prime", CheckV6, v6(join(nine, usable[32:])), ErrCertificate},
		{"v6 usable", CheckV6, v6(usable), nil},
		{"v6 zero point", CheckV6, v6(join(zero, usable[32:])), ErrCertificate},
		{"v6 invalid ML-KEM key", CheckV6, v6(outOfRange), ErrCertificate},
	} {
		if _, err := c.check(c.cert, address); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// For an Ed25519 key of low order, the neutral point and zero are a signature over one message in
// eight at least, so anybody can make its certificate by trying salts.
func TestCheckRefusesKeysAnybodyCanSignFor(t *testing.T) {
	const address = "a@example.test"
	x, err := x25519Public(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(make([]byte, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	neutral := append([]byte{1}, make([]byte, 31)...)
	forged := join(neutral, make([]byte, 32))
	notForged := errors.New("another salt")
	ff := strings.Repeat("ff", 30)
	for _, key := range []string{
		"01" + strings.Repeat("00", 31),        // the neutral point
		"01" + strings.Repeat("00", 30) + "80", // with the other sign
		"ee" + ff + "7f",                       // above the prime
		"ec" + ff + "7f",                       // order 2
		strings.Repeat("00", 32),               // order 4
		strings.Repeat("00", 31) + "80",        // order 4
		"ed" + ff + "7f",                       // order 4, above the prime
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	} {
		ed, err := hex.DecodeString(key)
		if err != nil {
			t.Fatal(err)
		}
		forge := func(digest []byte) error {
			if !ed25519.Verify(ed, digest, forged) {
				return notForged
			}
			return nil
		}
		s4 := signer{primary: v4Primary(ed), alg: algEdDSA, sign: func(digest []byte) ([]byte, error) {
			return append(mpi(neutral), mpi(forged[32:])...), forge(digest)
		}}
		s6 := signer{primary: v6Half(algMLDSA65, join(ed, ml.PublicKey().Bytes()), nil), alg: algMLDSA65, sign: func(digest []byte) ([]byte, error) {
			if err := forge(digest); err != nil {
				return nil, err
			}
			sig, err := ml.SignDeterministic(digest, &mldsa.Options{})
			return join(forged, sig), err
		}}
		sub4, sub6 := v4Subkey(x), v6Half(algMLKEM768, join(x, kem.EncapsulationKey().Bytes()), nil)
		var v4, v6 []byte
		for i := uint32(0); i < 1<<16 && (v4 == nil || v6 == nil); i++ {
			salts := make([]byte, 96)
			for j := range 6 { // each salt changes, so that each signature gets another digest
				binary.BigEndian.PutUint32(salts[16*j:], i)
			}
			if v4 == nil {
				if uid, binding, err := s4.v4Certify(address, sub4, salts[:32]); err == nil {
					v4 = assemble(s4.primary, nil, address, uid, &sub4, binding).Certificate
				}
			}
			if v6 == nil {
				direct, uid, err := s6.v6Certify(address, salts)
				if err != nil {
					continue
				}
				if binding, err := s6.v6Bind(sub6, salts); err == nil {
					v6 = assemble(s6.primary, direct, address, uid, &sub6, binding).Certificate
				}
			}
		}
		if v4 == nil || v6 == nil {
			t.Fatalf("%s: no certificate made", key)
		}
		if _, err := CheckV4(v4, address); !errors.Is(err, ErrCertificate) {
			t.Errorf("v4 %s: %v", key, err)
		}
		if _, err := CheckV6(v6, address); !errors.Is(err, ErrCertificate) {
			t.Errorf("v6 %s: %v", key, err)
		}
	}
}
