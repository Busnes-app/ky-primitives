package keyring1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var testContext = Context{App: "kydrive", OrgID: "org-1", UserID: "user-1", Purpose: "recovery", KeyVersion: 258}

func testSubkey() []byte { return bytes.Repeat([]byte{7}, SubkeyBytes) }

func mustSeal(t testing.TB, ctx Context, plaintext []byte) []byte {
	t.Helper()
	env, err := Seal(testSubkey(), ctx, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The file is ky-ui's test/fixtures/keyring-handoff-vectors.json, byte for byte.
func TestKyUIFixtureOpens(t *testing.T) {
	raw, err := os.ReadFile("../keyringhandoff/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Envelopes []struct {
			App        string `json:"app"`
			OrgID      string `json:"org_id"`
			UserID     string `json:"user_id"`
			Purpose    string `json:"purpose"`
			KeyVersion int    `json:"key_version"`
			Subkey     string `json:"subkey_hex"`
			Plaintext  string `json:"plaintext_hex"`
			Info       string `json:"info_hex"`
			Envelope   string `json:"envelope_hex"`
		} `json:"keyring_v1_envelopes"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Envelopes) < 3 {
		t.Fatalf("%d envelopes in the fixture, want at least 3", len(f.Envelopes))
	}
	for _, v := range f.Envelopes {
		ctx := Context{v.App, v.OrgID, v.UserID, v.Purpose, v.KeyVersion}
		if info, err := ctx.info(); err != nil || info != string(unhex(t, v.Info)) {
			t.Errorf("%s: info %q, %v", v.App, info, err)
		}
		got, err := Open(unhex(t, v.Subkey), ctx, unhex(t, v.Envelope))
		if err != nil || !bytes.Equal(got, unhex(t, v.Plaintext)) {
			t.Errorf("%s: got %x, %v", v.App, got, err)
		}
	}
}

func TestLayoutAndRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 64, MaxPlaintextBytes} {
		plaintext := bytes.Repeat([]byte{9}, size)
		env := mustSeal(t, testContext, plaintext)
		if len(env) != size+Overhead || !bytes.Equal(env[:5], []byte{1, 0, 0, 1, 2}) {
			t.Fatalf("size %d: %d bytes, header %x", size, len(env), env[:5])
		}
		got, err := Open(testSubkey(), testContext, env)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("size %d: %d bytes back, %v", size, len(got), err)
		}
	}
	if bytes.Equal(mustSeal(t, testContext, nil), mustSeal(t, testContext, nil)) {
		t.Fatal("two envelopes share a nonce")
	}
}

func TestOpenRefuses(t *testing.T) {
	env := mustSeal(t, testContext, []byte("secret"))
	with := func(change func(*Context)) Context {
		c := testContext
		change(&c)
		return c
	}
	header := func(at int, b byte) []byte {
		e := bytes.Clone(env)
		e[at] = b
		return e
	}
	other := testSubkey()
	other[31] ^= 1
	for name, tc := range map[string]struct {
		subkey []byte
		ctx    Context
		env    []byte
		want   error
	}{
		"other subkey":   {other, testContext, env, ErrOpen},
		"other app":      {testSubkey(), with(func(c *Context) { c.App = "kynotes" }), env, ErrOpen},
		"other org":      {testSubkey(), with(func(c *Context) { c.OrgID = "org-2" }), env, ErrOpen},
		"other user":     {testSubkey(), with(func(c *Context) { c.UserID = "user-2" }), env, ErrOpen},
		"other purpose":  {testSubkey(), with(func(c *Context) { c.Purpose = "local" }), env, ErrOpen},
		"other version":  {testSubkey(), with(func(c *Context) { c.KeyVersion = 1 }), env, ErrKeyVersion},
		"header raised":  {testSubkey(), with(func(c *Context) { c.KeyVersion = 259 }), header(4, 3), ErrOpen},
		"version byte 0": {testSubkey(), testContext, header(0, 0), ErrFormat},
		"version byte 2": {testSubkey(), testContext, header(0, 2), ErrFormat},
		"nil":            {testSubkey(), testContext, nil, ErrFormat},
		"too short":      {testSubkey(), testContext, env[:Overhead-1], ErrFormat},
		"last byte cut":  {testSubkey(), testContext, env[:len(env)-1], ErrOpen},
		"byte added":     {testSubkey(), testContext, append(bytes.Clone(env), 0), ErrOpen},
		"too long":       {testSubkey(), testContext, append(bytes.Clone(env), make([]byte, MaxPlaintextBytes)...), ErrTooLarge},
		"short subkey":   {testSubkey()[:31], testContext, env, ErrSubkey},
		"long subkey":    {append(testSubkey(), 0), testContext, env, ErrSubkey},
	} {
		if got, err := Open(tc.subkey, tc.ctx, tc.env); err != tc.want || got != nil {
			t.Errorf("%s: %d bytes, %v; want %v", name, len(got), err, tc.want)
		}
	}
}

func TestEveryChangedByteIsRefused(t *testing.T) {
	env := mustSeal(t, testContext, []byte("secret"))
	for i := range env {
		want := ErrOpen
		if i == 0 {
			want = ErrFormat
		} else if i < headerBytes {
			want = ErrKeyVersion
		}
		for bit := range 8 {
			bad := bytes.Clone(env)
			bad[i] ^= 1 << bit
			if got, err := Open(testSubkey(), testContext, bad); err != want || got != nil {
				t.Fatalf("byte %d bit %d: %d bytes, %v; want %v", i, bit, len(got), err, want)
			}
		}
	}
}

func TestContextIsChecked(t *testing.T) {
	env := mustSeal(t, testContext, nil)
	fields := map[string]func(*Context) *string{
		"app":     func(c *Context) *string { return &c.App },
		"org":     func(c *Context) *string { return &c.OrgID },
		"user":    func(c *Context) *string { return &c.UserID },
		"purpose": func(c *Context) *string { return &c.Purpose },
	}
	refused := func(name string, c Context) {
		t.Helper()
		if _, err := Seal(testSubkey(), c, nil); err != ErrContext {
			t.Errorf("Seal, %s: %v", name, err)
		}
		if _, err := Open(testSubkey(), c, env); err != ErrContext {
			t.Errorf("Open, %s: %v", name, err)
		}
	}
	for name, field := range fields {
		for _, bad := range []string{"", "a\x00b", "\xff", "\xed\xa0\x80", strings.Repeat("a", MaxFieldBytes+1)} {
			c := testContext
			*field(&c) = bad
			refused(name, c)
		}
		c := testContext
		*field(&c) = strings.Repeat("a", MaxFieldBytes)
		if _, err := Seal(testSubkey(), c, nil); err != nil {
			t.Errorf("%s of %d bytes: %v", name, MaxFieldBytes, err)
		}
	}
	for _, purpose := range []string{"master", "backup"} {
		c := testContext
		c.Purpose = purpose
		refused(purpose, c)
	}
	versions := []int{-1, 0}
	// Too large for a header, or for its four bytes. A 32-bit int cannot hold them.
	for _, v := range []int64{int64(MaxKeyVersion) + 1, 1<<32 + 258} {
		if int64(int(v)) == v {
			versions = append(versions, int(v))
		}
	}
	for _, v := range versions {
		c := testContext
		c.KeyVersion = v
		refused("key version", c)
	}
}

func TestSealRefuses(t *testing.T) {
	if _, err := Seal(testSubkey(), testContext, make([]byte, MaxPlaintextBytes+1)); err != ErrTooLarge {
		t.Errorf("large plaintext: %v", err)
	}
	if _, err := Seal(testSubkey()[:16], testContext, nil); err != ErrSubkey {
		t.Errorf("short subkey: %v", err)
	}
}

func TestWrapKeyIsCleared(t *testing.T) {
	for _, result := range []error{nil, errors.New("use failed")} {
		var kept []byte
		err := withWrapKey(testSubkey(), "info", func(key []byte) error {
			if len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
				t.Fatal("no wrap key was lent")
			}
			kept = key
			return result
		})
		if err != result || !bytes.Equal(kept, make([]byte, 32)) {
			t.Fatalf("result %v: got %v, and the key was not cleared", result, err)
		}
	}
}

// keyringJS is the SHA-256 of the ky-ui file that testdata/README.md names.
const keyringJS = "b5d30fc0574cf635ea771443d5ab74f570dddfd5a3ae13b3638205bbccf7b986"

// TestKeyringJS runs testdata/keyring.js, ky-ui's own file, in Node: it opens what Go sealed
// and Go opens what it sealed. KY_KEYRING_JS names another copy to test, such as a newer
// ky-ui. Without node it skips, unless KY_REQUIRE_WASM=1 (CI's job that installs Node).
func TestKeyringJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("KY_REQUIRE_WASM") == "1" {
			t.Fatal("KY_REQUIRE_WASM=1 but node is not on PATH")
		}
		t.Skip("node not on PATH")
	}
	path := os.Getenv("KY_KEYRING_JS")
	pinned := path == ""
	if path == "" {
		path = "testdata/keyring.js"
	}
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(src); pinned && hex.EncodeToString(sum[:]) != keyringJS {
		t.Fatalf("testdata/keyring.js is not ky-ui's file any more: SHA-256 %x", sum)
	}
	// As .mjs, because no package.json here says that a .js file is a module.
	module := filepath.Join(t.TempDir(), "keyring.mjs")
	if err := os.WriteFile(module, src, 0o600); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("AGE-SECRET-KEY-PQ-1TESTONLY")
	type jsContext struct {
		App        string `json:"app"`
		OrgID      string `json:"orgId"`
		UserID     string `json:"userId"`
		Purpose    string `json:"purpose"`
		KeyVersion int    `json:"keyVersion"`
	}
	contexts := []Context{
		testContext,
		{"kynotes", "org-ü", "user \"\\/<&>", "identity", 1},
		{"kypost", "\u2028", "🗂️ e\u0301", "mail-keyring", MaxKeyVersion},
	}
	job := struct {
		Subkey    string      `json:"subkey"`
		Plaintext string      `json:"plaintext"`
		Contexts  []jsContext `json:"contexts"`
		Sealed    []string    `json:"sealed"`
	}{Subkey: hex.EncodeToString(testSubkey()), Plaintext: hex.EncodeToString(plaintext)}
	for _, c := range contexts {
		job.Contexts = append(job.Contexts, jsContext(c))
		job.Sealed = append(job.Sealed, hex.EncodeToString(mustSeal(t, c, plaintext)))
	}
	in, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "testdata/interop.mjs", module)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.Bytes())
	}
	var out []struct {
		Plaintext string `json:"plaintext"`
		Envelope  string `json:"envelope"`
		Refused   int    `json:"refused"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out) != len(contexts) {
		t.Fatalf("%d results, %v", len(out), err)
	}
	for i, c := range contexts {
		if out[i].Plaintext != job.Plaintext {
			t.Errorf("%s: keyring.js opened %s", c.App, out[i].Plaintext)
		}
		if out[i].Refused != len(plaintext)+Overhead {
			t.Errorf("%s: keyring.js refused %d changed bytes of %d", c.App, out[i].Refused, len(plaintext)+Overhead)
		}
		if got, err := Open(testSubkey(), c, unhex(t, out[i].Envelope)); err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("%s: Go opened %q, %v", c.App, got, err)
		}
	}
}

// Whatever the bytes and the context, Open must not panic. The pinned envelope opens only for its
// own context. Anything else that opens must at least be an envelope for the context it opened for.
func FuzzOpen(f *testing.F) {
	plaintext := []byte("secret")
	// Sealed once and kept: every fuzz worker is a process of its own, so an envelope sealed here
	// would differ between them.
	env, err := hex.DecodeString("010000010294553fbb3714452fd3045d8f97e66aa2e917332a256a9ae934a3e77eb393a478f07f")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(env, testContext.App, testContext.OrgID, testContext.UserID, testContext.Purpose, testContext.KeyVersion)
	// Another good one, of "other": the target may not call it a forgery.
	other, err := hex.DecodeString("01000001025353f0b7ae2456053cdf745e66894816f8cc0a08141021c60ccbc12ac3a782f63d")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(other, testContext.App, testContext.OrgID, testContext.UserID, testContext.Purpose, testContext.KeyVersion)
	f.Add(env[:Overhead], "kydrive", "org-1", "user-1", "recovery", 258)
	f.Add([]byte{1, 0, 0, 1, 2}, "kydrive", "org-1", "user-1", "recovery", 258)
	f.Add([]byte{}, "", "\x00", "\xff", "master", -1)
	f.Fuzz(func(t *testing.T, in []byte, app, org, user, purpose string, keyVersion int) {
		ctx := Context{app, org, user, purpose, keyVersion}
		got, err := Open(testSubkey(), ctx, in)
		if err != nil {
			if got != nil {
				t.Fatal("bytes beside an error")
			}
			return
		}
		if bytes.Equal(in, env) && (ctx != testContext || !bytes.Equal(got, plaintext)) {
			t.Fatalf("the pinned envelope opened as %q for %+v", got, ctx)
		}
		if _, err := check(testSubkey(), ctx); err != nil || len(in) != len(got)+Overhead || in[0] != version ||
			binary.BigEndian.Uint32(in[1:headerBytes]) != uint32(ctx.KeyVersion) {
			t.Fatalf("opened %x for %+v", in, ctx)
		}
	})
}
