//go:build go1.27

package kt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/kt/internal/checkpoint"
	"github.com/Busnes-app/ky-primitives/kt/internal/epochlog"
	"github.com/Busnes-app/ky-primitives/kt/internal/policy"
)

type Policy = policy.Policy
type WitnessGroup = policy.Group

// TrustRoot comes from the trusted client release, never from the proof relay.
// Staff and Witnesses are C2SP vkeys; HybridLogKey is the tagged HybridSig key.
type TrustRoot struct {
	Cell         string   `json:"cell"`
	Origin       string   `json:"origin"`
	Log          string   `json:"log"`
	HybridLogKey []byte   `json:"hybrid_log_key"`
	Staff        string   `json:"staff"`
	Witnesses    []string `json:"witnesses"`
	Policy       Policy   `json:"policy"`
}

// Verifier owns one immutable, checked cell trust root.
type Verifier struct {
	cell, origin string
	log, staff   checkpoint.Verifier
	hybrid       *hybridsig.PublicKey
	hybridID     uint32
	witnesses    map[string]checkpoint.Verifier
	policy       Policy
}

// HybridCheckpointDomain separates log checkpoint signatures from other uses of the key.
const HybridCheckpointDomain = "ky-kt-checkpoint-v1"

// HybridCheckpointKeyID identifies a Ky HybridSig signature in a signed note.
// 0xff marks the custom C2SP signature type, followed by the NUL-terminated domain.
func HybridCheckpointKeyID(logName string, key []byte) uint32 {
	b := append([]byte(logName+"\n\xff"+HybridCheckpointDomain+"\x00"), key...)
	h := sha256.Sum256(b)
	return binary.BigEndian.Uint32(h[:4])
}

func NewVerifier(root TrustRoot) (*Verifier, error) {
	if _, err := Label(root.Cell, "tenant", "subject", "kind"); err != nil {
		return nil, err
	}
	if _, err := checkpoint.New(root.Origin, 0, epochlog.EmptyRoot); err != nil {
		return nil, err
	}
	log, err := checkpoint.ParseVerifier(root.Log)
	if err != nil || log.Type() != checkpoint.LogSignature {
		return nil, errors.New("kt: expected pinned Ed25519 log vkey")
	}
	hybrid, err := hybridsig.ParsePublicKey(root.HybridLogKey)
	if err != nil {
		return nil, fmt.Errorf("kt: hybrid log key: %w", err)
	}
	staff, err := checkpoint.ParseVerifier(root.Staff)
	if err != nil || staff.Type() != checkpoint.WitnessSignature {
		return nil, errors.New("kt: expected pinned staff witness vkey")
	}
	hybridEd := [ed25519.PublicKeySize]byte(root.HybridLogKey[len(root.HybridLogKey)-ed25519.PublicKeySize:])
	if staff.PublicKey() == log.PublicKey() || staff.PublicKey() == hybridEd {
		return nil, errors.New("kt: staff witness must use a different key from the log")
	}
	if err := root.Policy.Validate(); err != nil {
		return nil, err
	}
	p := root.Policy
	p.Groups = slices.Clone(p.Groups)
	witnesses := make(map[string]checkpoint.Verifier, len(root.Witnesses))
	used := map[[ed25519.PublicKeySize]byte]bool{log.PublicKey(): true, hybridEd: true, staff.PublicKey(): true}
	for _, raw := range root.Witnesses {
		w, err := checkpoint.ParseVerifier(raw)
		if err != nil || w.Type() != checkpoint.WitnessSignature {
			return nil, errors.New("kt: expected pinned independent witness vkey")
		}
		if _, repeated := witnesses[w.Name()]; repeated || w.Name() == staff.Name() || used[w.PublicKey()] {
			return nil, errors.New("kt: witness name or public key reused")
		}
		witnesses[w.Name()] = w
		used[w.PublicKey()] = true
	}
	for i, g := range p.Groups {
		p.Groups[i].Witnesses = slices.Clone(g.Witnesses)
		for _, name := range g.Witnesses {
			if _, ok := witnesses[name]; !ok {
				return nil, fmt.Errorf("kt: policy names unpinned independent witness %q", name)
			}
		}
	}
	return &Verifier{root.Cell, root.Origin, log, staff, hybrid, HybridCheckpointKeyID(log.Name(), root.HybridLogKey), witnesses, p}, nil
}

// Use selects the freshness window. With no prior key pin, use FirstSight even
// if a checkpoint for another key in the cell is already pinned.
type Use int

const (
	FirstSight Use = iota
	NewWrap
)

func (v *Verifier) VerifyCosigned(note string, use Use, now time.Time) (Head, error) {
	age := 10 * time.Minute
	switch use {
	case FirstSight:
	case NewWrap:
		age = 24 * time.Hour
	default:
		return Head{}, errors.New("kt: unknown freshness use")
	}
	if v == nil || v.hybrid == nil || now.Unix() < 0 || v.policy.Expired(now) || now.Before(v.policy.Released) {
		return Head{}, errors.New("kt: no active pinned policy")
	}
	c, err := checkpoint.Parse([]byte(note))
	if err != nil {
		return Head{}, err
	}
	if c.Origin() != v.origin {
		return Head{}, errors.New("kt: checkpoint does not match pinned origin")
	}
	if err := c.VerifyLog(v.log); err != nil {
		return Head{}, err
	}
	sig, ok := c.Signature(v.log.Name(), v.hybridID)
	if !ok || v.hybrid.Verify(HybridCheckpointDomain, []byte(c.Text()), sig) != nil {
		return Head{}, errors.New("kt: missing or invalid hybrid log signature")
	}
	fresh := func(w checkpoint.Verifier) (time.Time, bool) {
		raw, err := c.VerifyCosignature(w)
		if err != nil || raw > uint64(now.Unix()) {
			return time.Time{}, false
		}
		t := time.Unix(int64(raw), 0)
		return t, !t.Before(now.Add(-age)) && !t.After(v.policy.NotAfter)
	}
	if _, ok := fresh(v.staff); !ok {
		return Head{}, errors.New("kt: no qualifying staff cosignature")
	}
	cosigned := make(map[string]time.Time, len(v.witnesses))
	for name, w := range v.witnesses {
		if t, ok := fresh(w); ok {
			cosigned[name] = t
		}
	}
	if !v.policy.Accepts(cosigned, now) {
		return Head{}, errors.New("kt: no qualifying independent quorum")
	}
	return Head{c.Origin(), c.Size(), c.Root()}, nil
}

// EpochProof binds a map root to the newest epoch in a signed checkpoint.
type EpochProof struct {
	Index uint64 `json:"index"`
	Time  int64  `json:"time"`
	Root  Hash   `json:"root"`
	Proof []Hash `json:"proof"`
}

type ViewProof struct {
	Checkpoint  string     `json:"checkpoint"`
	Consistency []Hash     `json:"consistency"`
	Epoch       EpochProof `json:"epoch"`
}

// View authenticates one cell's map at a single checkpoint. Its zero value is invalid.
type View struct {
	cell string
	head Head
	root Hash
}

func (v View) Head() Head { return v.head }

// VerifyView checks the witnessed head, continuity from the persisted head, and
// the binding to the newest map root. Persist the new head only after success.
func (v *Verifier) VerifyView(p ViewProof, previous *Head, use Use, now time.Time) (View, error) {
	h, err := v.VerifyCosigned(p.Checkpoint, use, now)
	if err != nil {
		return View{}, err
	}
	if previous != nil {
		if err := VerifyConsistency(*previous, h, p.Consistency); err != nil {
			return View{}, err
		}
	} else if len(p.Consistency) != 0 {
		return View{}, errors.New("kt: consistency proof without a previous head")
	}
	e := p.Epoch
	if h.Size == 0 || e.Index != h.Size-1 || e.Time < 0 {
		return View{}, errors.New("kt: proof does not describe the newest epoch")
	}
	entry, err := epochlog.EpochLeaf(v.cell, e.Index, e.Root, time.Unix(e.Time, 0))
	if err != nil {
		return View{}, err
	}
	if err := VerifyInclusion(e.Index, h.Size, entry, h.Root, e.Proof); err != nil {
		return View{}, err
	}
	return View{v.cell, h, e.Root}, nil
}
