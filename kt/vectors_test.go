package kt_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Busnes-app/ky-primitives/kt"
)

func TestUpstreamVectors(t *testing.T) {
	var v struct {
		MapRoot   kt.Hash `json:"map_root"`
		MapProofs []struct {
			Label kt.Hash
			Proof kt.MapProof
			Found *kt.Leaf
		} `json:"map_proofs"`
		EpochLeaves []kt.Hash `json:"epoch_leaves"`
		LogRoots    []kt.Hash `json:"log_roots"`
		Inclusion   []struct {
			Index, Size uint64
			Proof       []kt.Hash
		}
		Consistency []struct {
			Old, Size uint64
			Proof     []kt.Hash
		}
	}
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.MapProofs) != 8 || len(v.Inclusion) != 5 || len(v.Consistency) != 5 {
		t.Fatal("incomplete upstream vectors")
	}
	for _, c := range v.MapProofs {
		got, err := kt.VerifyMapProof(v.MapRoot, c.Label, c.Proof)
		if err != nil || (got == nil) != (c.Found == nil) || (got != nil && *got != *c.Found) {
			t.Fatalf("map proof %s: %v, %v", c.Label, got, err)
		}
		wrong := v.MapRoot
		wrong[0] ^= 1
		if _, err := kt.VerifyMapProof(wrong, c.Label, c.Proof); err == nil {
			t.Fatal("map proof accepted against a changed root")
		}
	}
	for _, c := range v.Inclusion {
		root := v.LogRoots[c.Size-1]
		if err := kt.VerifyInclusion(c.Index, c.Size, v.EpochLeaves[c.Index], root, c.Proof); err != nil {
			t.Fatal(err)
		}
		root[0] ^= 1
		if err := kt.VerifyInclusion(c.Index, c.Size, v.EpochLeaves[c.Index], root, c.Proof); err == nil {
			t.Fatal("epoch proof accepted against a changed root")
		}
	}
	for _, c := range v.Consistency {
		a := kt.Head{Origin: "log.example.org", Size: c.Old, Root: v.LogRoots[c.Old-1]}
		b := kt.Head{Origin: a.Origin, Size: c.Size, Root: v.LogRoots[c.Size-1]}
		if err := kt.VerifyConsistency(a, b, c.Proof); err != nil {
			t.Fatal(err)
		}
		b.Root[0] ^= 1
		if err := kt.VerifyConsistency(a, b, c.Proof); err == nil {
			t.Fatal("consistency proof accepted against a changed root")
		}
	}
}
