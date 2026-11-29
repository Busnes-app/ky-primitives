//go:build go1.27

package kt

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Busnes-app/ky-primitives/hybridsig"
)

const (
	StatementDomain = "ky-kt-statement-v1"
	MessagesMaster  = "kymessages.master"
	MessagesDevices = "kymessages.devices"
	MaxBatch        = 100
)

var ErrRetired = errors.New("kt: key has been retired")

// StatementBody is the v1 signing payload: compact Go encoding/json in the
// field order below, standard padded base64 for bytes, with no trailing LF.
// A nil Previous is encoded as null; a non-nil Previous is lowercase hex.
type StatementBody struct {
	Cell     string `json:"cell"`
	Org      string `json:"org"`
	Subject  string `json:"subject"`
	Kind     string `json:"kind"`
	Version  uint64 `json:"version"`
	Previous *Hash  `json:"previous"`
	Action   string `json:"action"`
	Value    []byte `json:"value"`
	Created  int64  `json:"created"`
}

func (b StatementBody) SigningBytes() ([]byte, error) { return json.Marshal(b) }

// Statement extends the signing payload with signatures. The encoded statement
// (including its signatures) is what the map commits to.
type Statement struct {
	StatementBody
	Signature         []byte `json:"signature"`
	PreviousSignature []byte `json:"previous_signature,omitempty"`
}

func (s Statement) Verify(signer *hybridsig.PublicKey) error {
	b, err := s.SigningBytes()
	if err != nil {
		return err
	}
	return signer.Verify(StatementDomain, b, s.Signature)
}

func (s Statement) VerifyPrevious(signer *hybridsig.PublicKey) error {
	if s.Action != "rotate" {
		return errors.New("kt: only a rotation has a previous signature")
	}
	b, err := s.SigningBytes()
	if err != nil {
		return err
	}
	return signer.Verify(StatementDomain, b, s.PreviousSignature)
}

// Entry is an app-relayed sparse map proof and, for inclusion, the exact
// canonical statement bytes (base64 in a JSON envelope).
type Entry struct {
	MapProof  MapProof `json:"map_proof"`
	Statement []byte   `json:"statement"`
}

// VerifyStatement verifies inclusion and the statement binding, or returns nil
// for authenticated absence. The app must verify the statement's signature
// with the signer appropriate for its kind before using the value.
func (v View) VerifyStatement(tenant, subject, kind string, e Entry) (*Statement, error) {
	label, err := Label(v.cell, tenant, subject, kind)
	if err != nil {
		return nil, err
	}
	leaf, err := VerifyMapProof(v.root, label, e.MapProof)
	if err != nil {
		return nil, err
	}
	if leaf == nil {
		if len(e.Statement) != 0 {
			return nil, errors.New("kt: statement supplied for an absent label")
		}
		return nil, nil
	}
	if len(e.Statement) > 32<<10 || sha256.Sum256(e.Statement) != leaf.Statement {
		return nil, errors.New("kt: statement does not match proved leaf")
	}
	var s Statement
	if err := json.Unmarshal(e.Statement, &s); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, e.Statement) {
		return nil, errors.New("kt: noncanonical statement")
	}
	if s.Cell != v.cell || s.Org != tenant || s.Subject != subject || s.Kind != kind || s.Version != leaf.Version || s.Version == 0 {
		return nil, errors.New("kt: statement identity or version does not match proved leaf")
	}
	if !s.validAction() {
		return nil, errors.New("kt: invalid statement action or predecessor")
	}
	return &s, nil
}

func (s Statement) validAction() bool {
	if s.Action == "publish" {
		return s.Version == 1 && s.Previous == nil && len(s.PreviousSignature) == 0
	}
	if s.Version < 2 || s.Previous == nil {
		return false
	}
	switch s.Action {
	case "rotate":
		return len(s.PreviousSignature) == hybridsig.SignatureBytes
	case "reset":
		return len(s.PreviousSignature) == 0
	case "retire":
		return len(s.PreviousSignature) == 0 && len(s.Value) == 0
	default:
		return false
	}
}

// MessagesProof authenticates the master key and optionally the digest of a
// master-signed device list at the same epoch. A missing digest never attests
// to PQ capability; compare any supplied digest with the actual signed list.
type MessagesProof struct {
	Master  Entry  `json:"master"`
	Devices *Entry `json:"devices,omitempty"`
}

type MessagesLeaf struct {
	MasterVersion     uint64    `json:"master_version"`
	MasterFingerprint Hash      `json:"master_fingerprint"`
	Master            Statement `json:"master"`
	DeviceDigest      *Hash     `json:"device_digest,omitempty"`
}

// Prove checks the KyMessages proof of possession and that the key belongs to
// the requested tenant and user. A nil result proves absence. The caller still
// checks the master key on the app route and owns the version chain, key-change
// prompts and device-list authorization. Never treat absence as a usable key.
func (v View) Prove(tenant, user string, proof MessagesProof) (*MessagesLeaf, error) {
	s, err := v.VerifyStatement(tenant, user, MessagesMaster, proof.Master)
	if err != nil || s == nil {
		return nil, err
	}
	if s.Action == "retire" {
		return nil, ErrRetired
	}
	key, err := hybridsig.ParsePublicKey(s.Value)
	if err != nil {
		return nil, err
	}
	if err := s.Verify(key); err != nil {
		return nil, err
	}
	fp := sha256.Sum256(append([]byte("kymessages.master-fingerprint.v1\x00"), s.Value...))
	out := &MessagesLeaf{MasterVersion: s.Version, MasterFingerprint: fp, Master: *s}
	if proof.Devices != nil {
		d, err := v.VerifyStatement(tenant, user, MessagesDevices, *proof.Devices)
		if err != nil {
			return nil, err
		}
		if d != nil {
			if d.Action == "retire" {
				return nil, ErrRetired
			}
			if len(d.Value) != len(Hash{}) {
				return nil, errors.New("kt: invalid device-list digest")
			}
			if err := d.Verify(key); err != nil {
				return nil, err
			}
			digest := Hash(d.Value)
			out.DeviceDigest = &digest
		}
	}
	return out, nil
}

// ProveBatch verifies at most 100 requested users against one authenticated
// view. Proofs must be in request order. It returns nothing on any proof error;
// nil entries are authenticated absence, not trusted keys.
func (v View) ProveBatch(tenant string, users []string, proofs []MessagesProof) ([]*MessagesLeaf, error) {
	if len(users) == 0 || len(users) > MaxBatch || len(users) != len(proofs) {
		return nil, errors.New("kt: invalid proof batch size")
	}
	out := make([]*MessagesLeaf, len(users))
	for i, user := range users {
		leaf, err := v.Prove(tenant, user, proofs[i])
		if err != nil {
			return nil, fmt.Errorf("kt: proof %d: %w", i, err)
		}
		out[i] = leaf
	}
	return out, nil
}
