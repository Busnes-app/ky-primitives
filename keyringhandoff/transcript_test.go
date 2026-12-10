package keyringhandoff

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Busnes-app/ky-primitives/xwing"
)

type vectorFixture struct {
	CanonicalTranscripts []struct {
		Name            string `json:"name"`
		Parts           []any  `json:"parts"`
		ExpectedUTF8Hex string `json:"expected_utf8_hex"`
	} `json:"canonical_transcripts"`
	InvalidTranscripts []struct {
		Name           string `json:"name"`
		UTF16CodeUnits []int  `json:"utf16_code_units"`
		WTF8Hex        string `json:"wtf8_hex"`
	} `json:"invalid_transcripts"`
	HandoffXWing []struct {
		Name           string  `json:"name"`
		Seed           string  `json:"seed"`
		KeyringVersion string  `json:"keyring_version"`
		KeyVersion     int     `json:"key_version"`
		Binding        Binding `json:"binding"`
		AADHex         string  `json:"aad_hex"`
		InfoHex        string  `json:"info_hex"`
		Subkey         string  `json:"subkey"`
		SenderKey      string  `json:"sender_key"`
		Sealed         string  `json:"sealed"`
		TamperedSealed string  `json:"tampered_sealed"`
	} `json:"handoff_xwing"`
	DeriveSecret []struct {
		App         string `json:"app"`
		OrgID       string `json:"org_id"`
		UserID      string `json:"user_id"`
		Purpose     string `json:"purpose"`
		KeyVersion  int    `json:"key_version"`
		SubkeyHex   string `json:"subkey_hex"`
		InfoHex     string `json:"info_hex"`
		ExpectedHex string `json:"expected_hex"`
	} `json:"derive_secret"`
	KeyringV1Envelopes []struct {
		App         string `json:"app"`
		OrgID       string `json:"org_id"`
		UserID      string `json:"user_id"`
		Purpose     string `json:"purpose"`
		KeyVersion  int    `json:"key_version"`
		SubkeyHex   string `json:"subkey_hex"`
		NonceHex    string `json:"nonce_hex"`
		Plaintext   string `json:"plaintext_hex"`
		InfoHex     string `json:"info_hex"`
		EnvelopeHex string `json:"envelope_hex"`
	} `json:"keyring_v1_envelopes"`
}

func loadVectors(t *testing.T) vectorFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var f vectorFixture
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestMarshalTranscriptVectors(t *testing.T) {
	f := loadVectors(t)
	if len(f.CanonicalTranscripts) == 0 {
		t.Fatal("empty canonical_transcripts fixture")
	}
	for _, tc := range f.CanonicalTranscripts {
		t.Run(tc.Name, func(t *testing.T) {
			parts := make([]any, len(tc.Parts))
			for i, p := range tc.Parts {
				switch v := p.(type) {
				case json.Number:
					n, err := v.Int64()
					if err != nil {
						t.Fatal(err)
					}
					parts[i] = n
				default:
					parts[i] = v
				}
			}
			got, err := MarshalTranscript(parts...)
			if err != nil {
				t.Fatalf("MarshalTranscript: %v", err)
			}
			want := decodeHex(t, tc.ExpectedUTF8Hex)
			if !bytes.Equal(got, want) {
				t.Fatalf("got %q (%x), want %q (%x)", got, got, want, want)
			}
		})
	}
}

func TestMarshalTranscriptRejectsLoneSurrogatesAndBadTypes(t *testing.T) {
	f := loadVectors(t)
	if len(f.InvalidTranscripts) == 0 {
		t.Fatal("empty invalid_transcripts fixture")
	}
	for _, tc := range f.InvalidTranscripts {
		t.Run(tc.Name, func(t *testing.T) {
			bad := string(decodeHex(t, tc.WTF8Hex))
			if _, err := MarshalTranscript("ok", bad); !errors.Is(err, ErrTranscript) {
				t.Fatalf("got %v, want ErrTranscript", err)
			}
		})
	}
	for _, bad := range []any{nil, true, 1.5, struct{}{}, []byte("x")} {
		if _, err := MarshalTranscript(bad); !errors.Is(err, ErrTranscript) {
			t.Fatalf("type %T: got %v, want ErrTranscript", bad, err)
		}
	}
	if _, err := MarshalTranscript(string([]byte{0xff, 0xfe})); !errors.Is(err, ErrTranscript) {
		t.Fatalf("invalid utf8: got %v, want ErrTranscript", err)
	}
}

func TestHandoffXWingVectors(t *testing.T) {
	f := loadVectors(t)
	if len(f.HandoffXWing) < 2 {
		t.Fatalf("expected at least 2 handoff vectors, got %d", len(f.HandoffXWing))
	}
	strict := base64.RawURLEncoding.Strict()
	for _, tc := range f.HandoffXWing {
		t.Run(tc.Name, func(t *testing.T) {
			info, aad, err := HandoffTranscript(tc.Binding, tc.KeyVersion, tc.KeyringVersion)
			if err != nil {
				t.Fatalf("HandoffTranscript: %v", err)
			}
			if !bytes.Equal(aad, decodeHex(t, tc.AADHex)) {
				t.Fatalf("aad mismatch:\ngot  %x\nwant %s", aad, tc.AADHex)
			}
			if !bytes.Equal(info, decodeHex(t, tc.InfoHex)) {
				t.Fatalf("info mismatch:\ngot  %x\nwant %s", info, tc.InfoHex)
			}
			seed, err := strict.DecodeString(tc.Seed)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := xwing.FromSeed(seed)
			if err != nil {
				t.Fatal(err)
			}
			if gotPK := strict.EncodeToString(priv.Public().Bytes()); gotPK != tc.Binding.KeyringPK {
				t.Fatal("seed/public key mismatch")
			}
			sealed, err := strict.DecodeString(tc.Sealed)
			if err != nil {
				t.Fatal(err)
			}
			wantSubkey, err := strict.DecodeString(tc.Subkey)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := xwing.Open(priv, info, aad, sealed)
			if err != nil {
				t.Fatalf("xwing.Open: %v", err)
			}
			if !bytes.Equal(opened, wantSubkey) {
				t.Fatalf("opened subkey mismatch")
			}
			tampered, err := strict.DecodeString(tc.TamperedSealed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := xwing.Open(priv, info, aad, tampered); err == nil {
				t.Fatal("tampered packet opened")
			}
			mutated := tc.Binding
			mutated.Nonce += "x"
			badInfo, badAAD, err := HandoffTranscript(mutated, tc.KeyVersion, tc.KeyringVersion)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := xwing.Open(priv, badInfo, badAAD, sealed); err == nil {
				t.Fatal("tampered coordinate opened")
			}
		})
	}
}

func TestDeriveSecretAndKeyringV1Vectors(t *testing.T) {
	f := loadVectors(t)
	zeroSalt := make([]byte, 32)
	for _, tc := range f.DeriveSecret {
		t.Run("derive/"+tc.App+"/"+tc.Purpose, func(t *testing.T) {
			info := decodeHex(t, tc.InfoHex)
			got, err := hkdf.Key(sha256.New, decodeHex(t, tc.SubkeyHex), zeroSalt, string(info), 32)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, decodeHex(t, tc.ExpectedHex)) {
				t.Fatalf("got %x, want %s", got, tc.ExpectedHex)
			}
		})
	}
	for _, tc := range f.KeyringV1Envelopes {
		t.Run("envelope/"+tc.App+"/"+tc.Purpose, func(t *testing.T) {
			info := decodeHex(t, tc.InfoHex)
			wk, err := hkdf.Key(sha256.New, decodeHex(t, tc.SubkeyHex), zeroSalt, string(info), 32)
			if err != nil {
				t.Fatal(err)
			}
			blk, err := aes.NewCipher(wk)
			if err != nil {
				t.Fatal(err)
			}
			gcm, err := cipher.NewGCM(blk)
			if err != nil {
				t.Fatal(err)
			}
			env := decodeHex(t, tc.EnvelopeHex)
			if len(env) < 1+4+12+16 || env[0] != 0x01 || int(binary.BigEndian.Uint32(env[1:5])) != tc.KeyVersion {
				t.Fatal("bad envelope header")
			}
			nonce := env[5:17]
			if !bytes.Equal(nonce, decodeHex(t, tc.NonceHex)) {
				t.Fatal("nonce mismatch")
			}
			gotPT, err := gcm.Open(nil, nonce, env[17:], info)
			if err != nil {
				t.Fatalf("gcm.Open: %v", err)
			}
			if !bytes.Equal(gotPT, decodeHex(t, tc.Plaintext)) {
				t.Fatalf("plaintext mismatch")
			}
			env[len(env)-1] ^= 0x01
			if _, err := gcm.Open(nil, nonce, env[17:], info); err == nil {
				t.Fatal("tampered envelope opened")
			}
		})
	}
}
