//go:build go1.27

package kt_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/kt"
	"github.com/Busnes-app/ky-primitives/kt/internal/checkpoint"
	"github.com/Busnes-app/ky-primitives/kt/internal/epochlog"
	"github.com/Busnes-app/ky-primitives/kt/internal/smt"
)

var clock = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const origin = "log.example.org/test-cell"
const cell = "test-cell"

func signKey(name string) ed25519.PrivateKey {
	h := sha256.Sum256([]byte(name))
	return ed25519.NewKeyFromSeed(h[:])
}

func hybridKey(t *testing.T, name string) *hybridsig.PrivateKey {
	t.Helper()
	a, b := sha256.Sum256([]byte(name)), sha256.Sum256([]byte(name+"/ed"))
	k, err := hybridsig.FromSeeds(a[:], b[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func vkey(t *testing.T, name string, typ byte, key ed25519.PrivateKey) string {
	t.Helper()
	v, err := checkpoint.NewVerifier(name, typ, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return v.String()
}

func makeTrust(t *testing.T) kt.TrustRoot {
	t.Helper()
	return kt.TrustRoot{Cell: cell, Origin: origin, Log: vkey(t, "log", checkpoint.LogSignature, signKey("log")),
		HybridLogKey: hybridKey(t, "log").Public().Bytes(), Staff: vkey(t, "staff", checkpoint.WitnessSignature, signKey("staff")),
		Witnesses: []string{vkey(t, "one", checkpoint.WitnessSignature, signKey("one")), vkey(t, "two", checkpoint.WitnessSignature, signKey("two")),
			vkey(t, "three", checkpoint.WitnessSignature, signKey("three"))},
		Policy: kt.Policy{Name: "initial", Released: clock.AddDate(0, -1, 0), NotAfter: clock.AddDate(0, 1, 0),
			Groups: []kt.WitnessGroup{{Witnesses: []string{"one", "two", "three"}, Threshold: 2}}},
	}
}

func note(t *testing.T, logOrigin string, n uint64, root kt.Hash, stamps map[string]time.Time) string {
	t.Helper()
	c, err := checkpoint.New(logOrigin, n, root)
	if err != nil {
		t.Fatal(err)
	}
	line, err := c.SignLog("log", signKey("log"))
	if err != nil {
		t.Fatal(err)
	}
	output := c.Text() + "\n" + line
	k := hybridKey(t, "log")
	sig, err := k.Sign(kt.HybridCheckpointDomain, []byte(c.Text()))
	if err != nil {
		t.Fatal(err)
	}
	payload := append(binary.BigEndian.AppendUint32(nil, kt.HybridCheckpointKeyID("log", k.Public().Bytes())), sig...)
	output += "— log " + base64.StdEncoding.EncodeToString(payload) + "\n"
	for name, stamp := range stamps {
		line, err := c.Cosign(name, signKey(name), uint64(stamp.Unix()))
		if err != nil {
			t.Fatal(err)
		}
		output += line
	}
	return output
}

func quorum() map[string]time.Time {
	return map[string]time.Time{"staff": clock, "one": clock, "two": clock}
}

func TestQuorum(t *testing.T) {
	root := makeTrust(t)
	v, err := kt.NewVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		LogRoots []kt.Hash `json:"log_roots"`
	}
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors.LogRoots) == 0 {
		t.Fatalf("missing upstream checkpoint roots: %v", err)
	}
	signed := func(origin string, m map[string]time.Time) string {
		n := len(vectors.LogRoots)
		return note(t, origin, uint64(n), vectors.LogRoots[n-1], m)
	}
	good := signed(origin, quorum())
	if _, err := v.VerifyCosigned(good, kt.FirstSight, clock); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		use  kt.Use
		edit func(map[string]time.Time)
	}{
		{"stale first-sight quorum", kt.FirstSight, func(m map[string]time.Time) { m["one"] = clock.Add(-11 * time.Minute) }},
		{"stale wrap quorum", kt.NewWrap, func(m map[string]time.Time) { m["one"] = clock.Add(-25 * time.Hour) }},
		{"stale staff", kt.FirstSight, func(m map[string]time.Time) { m["staff"] = clock.Add(-11 * time.Minute) }},
		{"future witness", kt.FirstSight, func(m map[string]time.Time) { m["two"] = clock.Add(time.Second) }},
		{"missing staff", kt.NewWrap, func(m map[string]time.Time) { delete(m, "staff") }},
		{"unpinned witness", kt.FirstSight, func(m map[string]time.Time) { delete(m, "two"); m["other"] = clock }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := quorum()
			tc.edit(m)
			if _, err := v.VerifyCosigned(signed(origin, m), tc.use, clock); err == nil {
				t.Fatal("accepted nonqualifying quorum")
			}
		})
	}
	m := quorum()
	m["one"] = clock.Add(-11 * time.Minute)
	if _, err := v.VerifyCosigned(signed(origin, m), kt.NewWrap, clock); err != nil {
		t.Fatalf("new wrap should allow a quorum younger than 24 hours: %v", err)
	}
	lines := strings.Split(good, "\n")
	for _, omit := range []int{4, 5} {
		if _, err := v.VerifyCosigned(strings.Join(slices.Delete(slices.Clone(lines), omit, omit+1), "\n"), kt.FirstSight, clock); err == nil {
			t.Fatal("accepted without both log signatures")
		}
	}
	if _, err := v.VerifyCosigned(signed("other.example.org", quorum()), kt.FirstSight, clock); err == nil {
		t.Fatal("accepted another origin signed by the pinned keys")
	}
	past := root.Policy.NotAfter.Add(time.Second)
	for _, use := range []kt.Use{kt.FirstSight, kt.NewWrap} {
		m := map[string]time.Time{"staff": past, "one": past, "two": past}
		if _, err := v.VerifyCosigned(signed(origin, m), use, past); err == nil {
			t.Fatal("accepted expired policy")
		}
	}
	root.Witnesses[1] = vkey(t, "two", checkpoint.WitnessSignature, signKey("one"))
	if _, err := kt.NewVerifier(root); err == nil {
		t.Fatal("counted one Ed25519 public key as two witnesses")
	}
}

func TestKyMessagesProof(t *testing.T) {
	v, err := kt.NewVerifier(makeTrust(t))
	if err != nil {
		t.Fatal(err)
	}
	key := hybridKey(t, "master")
	var m smt.Map
	add := func(s kt.Statement, labelSubject string) (kt.Hash, []byte) {
		t.Helper()
		label, err := kt.Label(cell, s.Org, labelSubject, s.Kind)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		m, err = m.Set(smt.Leaf{Label: label, Version: 1, Statement: sha256.Sum256(b)})
		if err != nil {
			t.Fatal(err)
		}
		return label, b
	}
	statement := func(subject, kind string, value []byte) kt.Statement {
		t.Helper()
		b := kt.StatementBody{Cell: cell, Org: "tenant", Subject: subject, Kind: kind, Version: 1, Action: "publish", Value: value}
		payload, err := b.SigningBytes()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := key.Sign(kt.StatementDomain, payload)
		if err != nil {
			t.Fatal(err)
		}
		return kt.Statement{StatementBody: b, Signature: sig}
	}
	master := statement("alice", kt.MessagesMaster, key.Public().Bytes())
	ml, mb := add(master, "alice")
	older := m.Root()
	digest := kt.Hash{9}
	dl, db := add(statement("alice", kt.MessagesDevices, digest[:]), "alice")
	bad := statement("bad-signature", kt.MessagesMaster, key.Public().Bytes())
	bad.Signature[len(bad.Signature)-1] ^= 1
	bl, bb := add(bad, bad.Subject)
	wrongLabel, wrongBytes := add(master, "wrong-user")
	absent, err := kt.Label(cell, "tenant", "absent", kt.MessagesMaster)
	if err != nil {
		t.Fatal(err)
	}

	var tree epochlog.Tree
	for i, r := range []kt.Hash{older, m.Root()} {
		e, err := epochlog.EpochLeaf(cell, uint64(i), r, clock)
		if err != nil {
			t.Fatal(err)
		}
		tree.Append(epochlog.LeafHash(e[:]))
	}
	r1, _ := tree.Root(1)
	r2, _ := tree.Root(2)
	old := kt.Head{Origin: origin, Size: 1, Root: r1}
	lookup := func(idx, size uint64, root kt.Hash) kt.EpochProof {
		t.Helper()
		p, err := tree.InclusionProof(idx, size)
		if err != nil {
			t.Fatal(err)
		}
		return kt.EpochProof{Root: root, Time: clock.Unix(), Index: idx, Proof: p}
	}
	cp, _ := tree.ConsistencyProof(1, 2)
	p := kt.ViewProof{Checkpoint: note(t, origin, 2, r2, quorum()), Consistency: cp, Epoch: lookup(1, 2, m.Root())}
	view, err := v.VerifyView(p, &old, kt.FirstSight, clock)
	if err != nil {
		t.Fatal(err)
	}
	proof := kt.MessagesProof{Master: kt.Entry{MapProof: m.Prove(ml), Statement: mb}, Devices: &kt.Entry{MapProof: m.Prove(dl), Statement: db}}
	absence := kt.MessagesProof{Master: kt.Entry{MapProof: m.Prove(absent)}}
	batch, err := view.ProveBatch("tenant", []string{"alice", "absent"}, []kt.MessagesProof{proof, absence})
	if err != nil || batch[1] != nil || batch[0] == nil || batch[0].MasterVersion != 1 || batch[0].DeviceDigest == nil || *batch[0].DeviceDigest != digest {
		t.Fatalf("invalid verified batch: %v, %v", batch, err)
	}
	if want := sha256.Sum256(append([]byte("kymessages.master-fingerprint.v1\x00"), key.Public().Bytes()...)); batch[0].MasterFingerprint != want {
		t.Fatal("fingerprint differs from KyMessages")
	}
	if got, err := view.ProveBatch("tenant", make([]string, 101), make([]kt.MessagesProof, 101)); got != nil || err == nil || !strings.Contains(err.Error(), "batch size") {
		t.Fatal("did not enforce the batch limit")
	}
	alt := master
	alt.Created = 1
	payload, err := alt.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	alt.Signature, err = key.Sign(kt.StatementDomain, payload)
	if err != nil {
		t.Fatal(err)
	}
	altBytes, err := json.Marshal(alt)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user  string
		entry kt.Entry
	}{
		{"alice", kt.Entry{MapProof: m.Prove(ml), Statement: altBytes}},
		{"alice", kt.Entry{MapProof: m.Prove(absent), Statement: mb}},
		{"wrong-user", kt.Entry{MapProof: m.Prove(wrongLabel), Statement: wrongBytes}},
		{"bad-signature", kt.Entry{MapProof: m.Prove(bl), Statement: bb}},
	} {
		if got, err := view.Prove("tenant", tc.user, kt.MessagesProof{Master: tc.entry}); err == nil || got != nil {
			t.Fatalf("accepted unverified master proof for %s", tc.user)
		}
	}
	olderProof := p
	olderProof.Epoch = lookup(0, 2, older)
	if _, err := v.VerifyView(olderProof, &old, kt.FirstSight, clock); err == nil {
		t.Fatal("accepted a real proof for an older epoch")
	}
	rolledBack := kt.ViewProof{Checkpoint: note(t, origin, 1, r1, quorum()), Epoch: lookup(0, 1, older)}
	head := view.Head()
	if _, err := v.VerifyView(rolledBack, &head, kt.FirstSight, clock); err == nil {
		t.Fatal("accepted rollback from a newer pinned head")
	}
	fork := head
	fork.Root[0] ^= 1
	if _, err := v.VerifyView(p, &fork, kt.FirstSight, clock); !errors.Is(err, kt.ErrFork) {
		t.Fatalf("did not report fork: %v", err)
	}
}
