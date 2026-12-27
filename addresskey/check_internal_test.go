//go:build go1.27

package addresskey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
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
	for _, c := range []struct {
		name  string
		check func([]byte, string) (*Key, error)
		cert  []byte
		want  error
	}{
		{"v4 usable", CheckV4, v4(usable[:32]), nil},
		{"v4 zero point", CheckV4, v4(zero), ErrCertificate},
		{"v6 usable", CheckV6, v6(usable), nil},
		{"v6 zero point", CheckV6, v6(join(zero, usable[32:])), ErrCertificate},
		{"v6 invalid ML-KEM key", CheckV6, v6(outOfRange), ErrCertificate},
	} {
		if _, err := c.check(c.cert, address); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
