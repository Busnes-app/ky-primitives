//go:build go1.27

package addresskey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
)

// ErrCertificate reports a certificate that V4 or V6 can't have made for the address.
var ErrCertificate = errors.New("addresskey: not a certificate of this form for this address")

const (
	saltBytes = 32
	// Ed25519 and then ML-DSA-65, as algorithm 30 has its keys and signatures.
	v6PublicBytes    = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	v6SignatureBytes = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
	v6SubkeyBytes    = 32 + mlkem.EncapsulationKeySize768
)

// CheckV4 reads a certificate made by V4 for address, for somebody who doesn't have the secret:
// a server that is asked to publish it. It accepts nothing but the frozen form, byte for byte,
// with valid self-signatures, and says ErrCertificate for everything else, or ErrAddress if address
// isn't one. Private is nil.
//
// It can't tell whether the keys were calculated from a secret, or from which one.
func CheckV4(certificate []byte, address string) (*Key, error) {
	return checkCertificate(certificate, address, checkV4)
}

// CheckV6 is CheckV4 for a certificate made by V6.
func CheckV6(certificate []byte, address string) (*Key, error) {
	return checkCertificate(certificate, address, checkV6)
}

// checkCertificate makes the certificate again from what is free in it, the public keys, salts
// and signatures, and compares. So the form is written down in one place only.
func checkCertificate(certificate []byte, address string, again func(packets [][]byte, address string) (*Key, error)) (*Key, error) {
	address, err := Normalize(address)
	if err != nil {
		return nil, err
	}
	packets, ok := split(certificate)
	if !ok {
		return nil, ErrCertificate
	}
	k, err := again(packets, address)
	if err != nil || !bytes.Equal(k.Certificate, certificate) {
		return nil, ErrCertificate
	}
	k.Private = nil
	return k, nil
}

func checkV4(packets [][]byte, address string) (*Key, error) {
	if len(packets) != 5 { // key, user ID, certification, subkey, binding
		return nil, ErrCertificate
	}
	ed, ok := tail(packets[0], 0, ed25519.PublicKeySize)
	x, ok2 := tail(packets[3], len(kdfParams), 32)
	if !ok || !ok2 || !ed25519Usable(ed) || !x25519Usable(x) {
		return nil, ErrCertificate
	}
	var salts []byte
	var signatures [][]byte
	for _, p := range [][]byte{packets[2], packets[4]} {
		_, after, found := bytes.Cut(p, []byte(saltNotation))
		signature, ok := v4Numbers(p)
		if !found || len(after) < 16 || !ok {
			return nil, ErrCertificate
		}
		salts, signatures = append(salts, after[:16]...), append(signatures, signature)
	}
	primary, subkey := v4Primary(ed), v4Subkey(x)
	s := signer{primary: primary, alg: algEdDSA, sign: func(digest []byte) ([]byte, error) {
		signature := signatures[0]
		signatures = signatures[1:]
		r, rest, ok := number(signature)
		sPart, _, ok2 := number(rest)
		if !ok || !ok2 || !ed25519.Verify(ed, digest, slices.Concat(r, sPart)) {
			return nil, ErrCertificate
		}
		return append(mpi(r), mpi(sPart)...), nil
	}}
	uid, binding, err := s.v4Certify(address, subkey, salts)
	if err != nil {
		return nil, err
	}
	return assemble(primary, nil, address, uid, &subkey, binding), nil
}

func checkV6(packets [][]byte, address string) (*Key, error) {
	if len(packets) != 6 { // key, direct-key signature, user ID, certification, subkey, binding
		return nil, ErrCertificate
	}
	public, ok := tail(packets[0], 0, v6PublicBytes)
	encrypt, ok2 := tail(packets[4], 0, v6SubkeyBytes)
	if !ok || !ok2 || !ed25519Usable(public[:ed25519.PublicKeySize]) || !x25519Usable(encrypt[:32]) {
		return nil, ErrCertificate
	}
	if _, err := mlkem.NewEncapsulationKey768(encrypt[32:]); err != nil {
		return nil, ErrCertificate
	}
	ed := ed25519.PublicKey(public[:ed25519.PublicKeySize])
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public[ed25519.PublicKeySize:])
	if err != nil {
		return nil, ErrCertificate
	}
	var salts []byte
	var signatures [][]byte
	for _, p := range [][]byte{packets[1], packets[3], packets[5]} {
		end, ok := tail(p, 0, saltBytes+v6SignatureBytes)
		if !ok {
			return nil, ErrCertificate
		}
		salts, signatures = append(salts, end[:saltBytes]...), append(signatures, end[saltBytes:])
	}
	primary, subkey := v6Half(algMLDSA65, public, nil), v6Half(algMLKEM768, encrypt, nil)
	s := signer{primary: primary, alg: algMLDSA65, sign: func(digest []byte) ([]byte, error) {
		signature := signatures[0]
		signatures = signatures[1:]
		if !ed25519.Verify(ed, digest, signature[:ed25519.SignatureSize]) ||
			mldsa.Verify(ml, digest, signature[ed25519.SignatureSize:], &mldsa.Options{}) != nil {
			return nil, ErrCertificate
		}
		return signature, nil
	}}
	direct, uid, err := s.v6Certify(address, salts)
	if err != nil {
		return nil, err
	}
	binding, err := s.v6Bind(subkey, salts)
	if err != nil {
		return nil, err
	}
	return assemble(primary, direct, address, uid, &subkey, binding), nil
}

// split returns the bodies of the packets. Only the comparison at the end checks their headers.
func split(b []byte) (bodies [][]byte, ok bool) {
	for len(b) > 0 {
		if len(b) < 2 || len(bodies) == 6 {
			return nil, false
		}
		h, n := 2, int(b[1])
		if n >= 192 {
			if n >= 224 || len(b) < 3 {
				return nil, false
			}
			h, n = 3, (n-192)<<8+int(b[2])+192
		}
		if len(b) < h+n {
			return nil, false
		}
		bodies, b = append(bodies, b[h:h+n]), b[h+n:]
	}
	return bodies, true
}

// tail returns the n bytes of b that end where its last skip bytes begin.
func tail(b []byte, skip, n int) ([]byte, bool) {
	if len(b) < skip+n {
		return nil, false
	}
	return b[len(b)-skip-n : len(b)-skip], true
}

// v4Numbers returns what follows the hashed part of a v4 signature packet: its two numbers.
func v4Numbers(p []byte) ([]byte, bool) {
	if len(p) < 6 {
		return nil, false
	}
	n := 6 + int(binary.BigEndian.Uint16(p[4:])) + 4 // no unhashed subpackets, then two bytes of the digest
	if len(p) < n {
		return nil, false
	}
	return p[n:], true
}

// number reads an OpenPGP number of at most 32 bytes, with the leading zeros put back.
func number(b []byte) (n, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	size := (int(binary.BigEndian.Uint16(b)) + 7) / 8
	if size > 32 || len(b) < 2+size {
		return nil, nil, false
	}
	n = make([]byte, 32)
	copy(n[32-size:], b[2:])
	return n, b[2+size:], true
}

var fieldPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// coordinate reads the 32 bytes of a point's coordinate, which has one form only: below the prime.
func coordinate(b []byte) (*big.Int, bool) {
	b = slices.Clone(b)
	slices.Reverse(b)
	n := new(big.Int).SetBytes(b)
	return n, n.Cmp(fieldPrime) < 0
}

// ed25519Usable refuses the few keys for which anybody can make a signature that Verify accepts:
// those of low order. They are the same points as X25519's, under u = (1+y) / (1-y).
func ed25519Usable(key []byte) bool {
	key = slices.Clone(key)
	key[31] &= 0x7f // the sign of x
	y, ok := coordinate(key)
	if !ok {
		return false
	}
	one := big.NewInt(1)
	u := new(big.Int).Sub(one, y)
	if u.ModInverse(u.Mod(u, fieldPrime), fieldPrime) == nil {
		return false // y = 1, the neutral point
	}
	u.Mod(u.Mul(u, y.Add(y, one)), fieldPrime)
	point := u.FillBytes(make([]byte, 32))
	slices.Reverse(point)
	return x25519Usable(point)
}

// x25519Usable refuses the few points that give everybody the same shared secret, and second forms
// of a point, which ECDH would take.
func x25519Usable(point []byte) bool {
	if _, ok := coordinate(point); !ok {
		return false
	}
	public, err := ecdh.X25519().NewPublicKey(point)
	if err != nil {
		return false
	}
	any32, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		return false
	}
	_, err = any32.ECDH(public)
	return err == nil
}
