// Package kt verifies proofs relayed by app servers against a client's pinned
// key-transparency trust roots. It does not fetch keys or persist client pins.
package kt

import (
	"crypto/sha256"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Busnes-app/ky-primitives/kt/internal/epochlog"
	"github.com/Busnes-app/ky-primitives/kt/internal/smt"
)

type Hash = smt.Hash
type Leaf = smt.Leaf
type MapProof = smt.Proof

// Label derives the v1 map index for a known cell, tenant, subject and key kind.
func Label(cell, tenant, subject, kind string) (Hash, error) {
	for _, s := range []string{cell, tenant, subject, kind} {
		if s == "" || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return Hash{}, errors.New("kt: invalid label field")
		}
	}
	if _, err := epochlog.EpochLeaf(cell, 0, Hash{}, time.Unix(0, 0)); err != nil {
		return Hash{}, err
	}
	return sha256.Sum256([]byte(strings.Join([]string{"ky-kt/label/v1", cell, tenant, subject, kind}, "\x00"))), nil
}

// VerifyMapProof returns a leaf or nil for authenticated absence.
func VerifyMapProof(root, label Hash, proof MapProof) (*Leaf, error) {
	return proof.Verify(root, label)
}

// VerifyInclusion authenticates a v1 epoch entry (before the RFC 6962 leaf hash).
func VerifyInclusion(index, size uint64, epoch, root Hash, proof []Hash) error {
	return epochlog.VerifyInclusion(index, size, epochlog.LeafHash(epoch[:]), root, proof)
}

// Head is the data a caller persists after verifying a checkpoint. Store it
// under the pinned cell and log keys, never populate it from a server response.
type Head struct {
	Origin string `json:"origin"`
	Size   uint64 `json:"size"`
	Root   Hash   `json:"root"`
}

var ErrFork = errors.New("kt: different roots at the same checkpoint size")

// VerifyConsistency checks that two authenticated heads belong to one history.
func VerifyConsistency(previous, next Head, proof []Hash) error {
	if previous.Origin == "" || previous.Origin != next.Origin {
		return errors.New("kt: checkpoint origin changed")
	}
	if previous.Size == next.Size && previous.Root != next.Root {
		return ErrFork
	}
	return epochlog.VerifyConsistency(previous.Size, next.Size, previous.Root, next.Root, proof)
}
