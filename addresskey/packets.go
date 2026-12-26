//go:build go1.27

package addresskey

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha1" // #nosec G505 -- a v4 fingerprint is SHA-1 by definition
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/bits"
)

// OpenPGP numbers (RFC 9580 sections 5, 9; RFC 9980 for 30 and 35).
const (
	tagSignature    = 2
	tagSecretKey    = 5
	tagPublicKey    = 6
	tagSecretSubkey = 7
	tagUserID       = 13
	tagPublicSubkey = 14

	algECDH       = 18
	algEdDSA      = 22
	algEd25519    = 27
	algMLDSA65    = 30
	algMLKEM768   = 35
	sigUserID     = 0x13
	sigSubkey     = 0x18
	sigDirect     = 0x1f
	critical      = 0x80
	saltNotation  = "salt@notations.openpgpjs.org"
	certifyAndUse = 0x03
	encrypts      = 0x0c
)

var (
	created   = binary.BigEndian.AppendUint32(nil, CreatedAt)
	oidEd     = []byte{9, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}
	oidX      = []byte{10, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
	kdfParams = []byte{3, 1, 0x0a, 9} // SHA-512, AES-256
)

// half is a primary key or subkey: the public packet body and what a secret packet adds to it.
type half struct {
	public []byte
	secret []byte
}

func (h half) version() byte { return h.public[0] }

// hashed is how a key enters a fingerprint or signature.
func (h half) hashed() []byte {
	if h.version() == 4 {
		return append(binary.BigEndian.AppendUint16([]byte{0x99}, uint16(len(h.public))), h.public...)
	}
	return append(binary.BigEndian.AppendUint32([]byte{0x9b}, uint32(len(h.public))), h.public...)
}

func (h half) fingerprint() []byte {
	if h.version() == 4 {
		f := sha1.Sum(h.hashed()) // #nosec G401 -- see the import
		return f[:]
	}
	f := sha256.Sum256(h.hashed())
	return f[:]
}

// signer makes the self-signatures of one primary key.
type signer struct {
	primary half
	alg     byte
	sign    func(digest []byte) ([]byte, error)
}

// signature returns a signature packet over signed, the bytes hashed before the signature's own.
func (s signer) signature(kind byte, salt, subpackets, signed []byte) ([]byte, error) {
	var body, digest []byte
	if s.primary.version() == 4 {
		body = binary.BigEndian.AppendUint16([]byte{4, kind, s.alg, 8}, uint16(len(subpackets)))
		body = append(body, subpackets...)
		h := sha256.New()
		h.Write(signed)
		h.Write(body)
		h.Write(binary.BigEndian.AppendUint32([]byte{4, 0xff}, uint32(len(body))))
		digest = h.Sum(nil)
		body = append(body, 0, 0)
	} else {
		body = binary.BigEndian.AppendUint32([]byte{6, kind, s.alg, 10}, uint32(len(subpackets)))
		body = append(body, subpackets...)
		h := sha512.New()
		h.Write(salt)
		h.Write(signed)
		h.Write(body)
		h.Write(binary.BigEndian.AppendUint32([]byte{6, 0xff}, uint32(len(body))))
		digest = h.Sum(nil)
		body = append(body, 0, 0, 0, 0)
	}
	body = append(body, digest[:2]...)
	if s.primary.version() == 6 {
		body = append(append(body, byte(len(salt))), salt...)
	}
	sig, err := s.sign(digest)
	if err != nil {
		return nil, err
	}
	return packet(tagSignature, append(body, sig...)), nil
}

func v4Key(secret []byte, address string) (*Key, error) {
	seed, err := derive(secret, "v4-sign", address, 32)
	if err != nil {
		return nil, err
	}
	x, err := derive(secret, "v4-encrypt", address, 32)
	if err != nil {
		return nil, err
	}
	salt, err := derive(secret, "v4-salt", address, 32)
	if err != nil {
		return nil, err
	}
	xPub, err := x25519Public(x)
	if err != nil {
		return nil, err
	}
	ed := ed25519.NewKeyFromSeed(seed)

	primary := half{public: join([]byte{4}, created, []byte{algEdDSA}, oidEd, mpi(append([]byte{0x40}, ed[32:]...)))}
	primary.secret = v4Secret(seed)
	subkey := half{public: join([]byte{4}, created, []byte{algECDH}, oidX, mpi(append([]byte{0x40}, xPub...)), kdfParams)}
	// The one value OpenPGP stores in another form: clamped, and as a big-endian number.
	stored := make([]byte, 32)
	for i := range x {
		stored[31-i] = x[i]
	}
	stored[31] &= 248
	stored[0] = stored[0]&127 | 64
	subkey.secret = v4Secret(stored)

	s := signer{primary: primary, alg: algEdDSA, sign: func(digest []byte) ([]byte, error) {
		sig := ed25519.Sign(ed, digest)
		return append(mpi(sig[:32]), mpi(sig[32:])...), nil
	}}
	fp := primary.fingerprint()
	issuerID := subpacket(16, fp[12:])
	issuer := subpacket(33, append([]byte{4}, fp...))
	notation := func(salt []byte) []byte {
		return subpacket(20, join([]byte{0, 0, 0, 0, 0, byte(len(saltNotation)), 0, byte(len(salt))}, []byte(saltNotation), salt))
	}
	uid, err := s.signature(sigUserID, nil, join(
		subpacket(2|critical, created),
		subpacket(11, []byte{9, 7}),
		issuerID,
		notation(salt[:16]),
		subpacket(21, []byte{8}),
		subpacket(22, []byte{0, 2}),
		subpacket(25, []byte{1}),
		subpacket(27|critical, []byte{certifyAndUse}),
		subpacket(30, []byte{1}),
		issuer,
	), join(primary.hashed(), hashedUserID(address)))
	if err != nil {
		return nil, err
	}
	binding, err := s.signature(sigSubkey, nil, join(
		subpacket(2|critical, created),
		issuerID,
		notation(salt[16:]),
		subpacket(27|critical, []byte{encrypts}),
		issuer,
	), join(primary.hashed(), subkey.hashed()))
	if err != nil {
		return nil, err
	}
	return assemble(primary, nil, address, uid, &subkey, binding), nil
}

func v6Key(secret []byte, address string) (*Key, error) {
	seeds, err := derive(secret, "v6-sign", address, 32+32)
	if err != nil {
		return nil, err
	}
	dec, err := derive(secret, "v6-encrypt", address, 32+mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	salts, err := derive(secret, "v6-salt", address, 3*32)
	if err != nil {
		return nil, err
	}
	ed := ed25519.NewKeyFromSeed(seeds[:32])
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seeds[32:])
	if err != nil {
		return nil, fmt.Errorf("addresskey: %w", err)
	}
	xPub, err := x25519Public(dec[:32])
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.NewDecapsulationKey768(dec[32:])
	if err != nil {
		return nil, fmt.Errorf("addresskey: %w", err)
	}

	primary := v6Half(algMLDSA65, join(ed[32:], ml.PublicKey().Bytes()), seeds)
	subkey := v6Half(algMLKEM768, join(xPub, kem.EncapsulationKey().Bytes()), dec)
	s := signer{primary: primary, alg: algMLDSA65, sign: func(digest []byte) ([]byte, error) {
		// Deterministic, so that a certificate has one form only. Both halves sign the digest.
		sig, err := ml.SignDeterministic(digest, &mldsa.Options{})
		if err != nil {
			return nil, fmt.Errorf("addresskey: %w", err)
		}
		return append(ed25519.Sign(ed, digest), sig...), nil
	}}
	direct, uid, err := s.v6Certify(address, salts)
	if err != nil {
		return nil, err
	}
	binding, err := s.signature(sigSubkey, salts[64:], join(
		subpacket(2|critical, created),
		subpacket(27|critical, []byte{encrypts}),
		s.v6Issuer(),
	), join(primary.hashed(), subkey.hashed()))
	if err != nil {
		return nil, err
	}
	return assemble(primary, direct, address, uid, &subkey, binding), nil
}

func memberKey(secret []byte) (*Key, error) {
	salts, err := derive(secret, "member-salt", "", 2*32)
	if err != nil {
		return nil, err
	}
	ed := ed25519.NewKeyFromSeed(secret)
	s := signer{primary: v6Half(algEd25519, ed[32:], secret), alg: algEd25519, sign: func(digest []byte) ([]byte, error) {
		return ed25519.Sign(ed, digest), nil
	}}
	direct, uid, err := s.v6Certify(MemberUserID, salts)
	if err != nil {
		return nil, err
	}
	return assemble(s.primary, direct, MemberUserID, uid, nil, nil), nil
}

// v6Certify makes the direct-key signature, which carries the preferences, and the user ID's.
func (s signer) v6Certify(userID string, salts []byte) (direct, uid []byte, err error) {
	direct, err = s.signature(sigDirect, salts[:32], join(
		subpacket(2|critical, created),
		subpacket(11, []byte{9, 7}),
		subpacket(21, []byte{10, 8}),
		subpacket(22, []byte{0, 2}),
		subpacket(27|critical, []byte{certifyAndUse}),
		subpacket(30, []byte{9}),
		s.v6Issuer(),
		subpacket(39, []byte{9, 2, 7, 2}),
	), s.primary.hashed())
	if err != nil {
		return nil, nil, err
	}
	uid, err = s.signature(sigUserID, salts[32:64], join(
		subpacket(2|critical, created),
		subpacket(25, []byte{1}),
		s.v6Issuer(),
	), join(s.primary.hashed(), hashedUserID(userID)))
	return direct, uid, err
}

func (s signer) v6Issuer() []byte {
	return subpacket(33|critical, append([]byte{6}, s.primary.fingerprint()...))
}

// assemble puts the packets in order, once with the public and once with the secret keys.
func assemble(primary half, direct []byte, userID string, uid []byte, subkey *half, binding []byte) *Key {
	k := &Key{Fingerprint: primary.fingerprint()}
	middle := join(direct, packet(tagUserID, []byte(userID)), uid)
	k.Certificate = join(packet(tagPublicKey, primary.public), middle)
	k.Private = join(packet(tagSecretKey, join(primary.public, primary.secret)), middle)
	if subkey != nil {
		k.Subkey = subkey.fingerprint()
		k.Certificate = join(k.Certificate, packet(tagPublicSubkey, subkey.public), binding)
		k.Private = join(k.Private, packet(tagSecretSubkey, join(subkey.public, subkey.secret)), binding)
	}
	return k
}

func v6Half(alg byte, public, secret []byte) half {
	return half{
		public: join([]byte{6}, created, []byte{alg}, binary.BigEndian.AppendUint32(nil, uint32(len(public))), public),
		secret: join([]byte{0}, secret), // 0: not locked; v6 has no checksum then
	}
}

// v4Secret is an unlocked v4 secret: usage 0, the number, and the sum of its bytes.
func v4Secret(b []byte) []byte {
	m := mpi(b)
	var sum uint16
	for _, c := range m {
		sum += uint16(c)
	}
	return binary.BigEndian.AppendUint16(join([]byte{0}, m), sum)
}

func x25519Public(secret []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil {
		return nil, fmt.Errorf("addresskey: %w", err)
	}
	return k.PublicKey().Bytes(), nil
}

func hashedUserID(id string) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0xb4}, uint32(len(id))), id...)
}

// mpi writes b as an OpenPGP number: its length in bits, then its bytes without leading zeros.
func mpi(b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	n := 0
	if len(b) > 0 {
		n = 8*(len(b)-1) + bits.Len8(b[0])
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(n)), b...)
}

func packet(tag byte, body []byte) []byte {
	return join([]byte{0xc0 | tag}, length(len(body)), body)
}

// subpacket has a one-byte length: none here is longer than 191 bytes.
func subpacket(kind byte, body []byte) []byte {
	return join([]byte{byte(len(body) + 1), kind}, body)
}

// length is the shortest new-format packet length. No packet here reaches 8384 bytes.
func length(n int) []byte {
	if n < 192 {
		return []byte{byte(n)}
	}
	return []byte{byte((n-192)>>8) + 192, byte(n - 192)}
}

func join(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
