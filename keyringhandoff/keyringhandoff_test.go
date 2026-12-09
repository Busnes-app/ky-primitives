package keyringhandoff

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/xwing"
)

const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

const authURL = "https://id.example.com/oauth/authorize?client_id=app&state=s"

func newPK(t *testing.T) string {
	t.Helper()
	k, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Public().Bytes())
}

func TestValidatePublicKey(t *testing.T) {
	pk := newPK(t)
	if len(pk) != 1622 {
		t.Fatalf("canonical length %d, want 1622", len(pk))
	}
	if err := ValidatePublicKey(pk); err != nil {
		t.Fatal(err)
	}
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)
	raw, _ := base64.RawURLEncoding.DecodeString(pk)
	std := base64.StdEncoding.EncodeToString(raw)
	// 1216 bytes leave 4 unused bits in the last character: a lenient decoder accepts a second spelling.
	i := strings.IndexByte(b64, pk[len(pk)-1])
	alt := pk[:len(pk)-1] + string(b64[i^1])
	cases := map[string]string{
		"empty":        "",
		"p256":         base64.RawURLEncoding.EncodeToString(p256.PublicKey().Bytes()),
		"padded":       base64.URLEncoding.EncodeToString(raw) + "==",
		"std alphabet": std,
		"short":        pk[:len(pk)-4],
		"long":         pk + "AAAA",
		"whitespace":   pk[:10] + "\n" + pk[10:],
		"noncanonical": alt,
		"percent":      strings.ReplaceAll(pk, "-", "%2D"),
	}
	for name, v := range cases {
		if v == pk {
			continue // the key happened not to contain the character under test
		}
		if err := ValidatePublicKey(v); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if alt == pk {
		t.Fatal("test did not build a non-canonical spelling")
	}
	if _, err := base64.RawURLEncoding.DecodeString(alt); err != nil {
		t.Fatal("non-canonical spelling must decode leniently for this test to mean anything")
	}
}

func TestWithKeyringPK(t *testing.T) {
	pk := newPK(t)
	got, err := WithKeyringPK(authURL, pk)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	q := u.Query()
	if q.Get(Param) != pk || q.Get("client_id") != "app" || q.Get("state") != "s" {
		t.Fatalf("query %v", q)
	}
	if _, err := WithKeyringPK("http://localhost:8080/a", pk); err != nil {
		t.Errorf("loopback http: %v", err)
	}
	bad := []string{
		"http://id.example.com/a", "/oauth/authorize", "https://u:p@id.example.com/a",
		authURL + "#x", authURL + "&keyring_pk=other", authURL + "&prompt=none", "https:///a", "",
	}
	for _, b := range bad {
		if _, err := WithKeyringPK(b, pk); err == nil {
			t.Errorf("%q accepted", b)
		}
	}
	if _, err := WithKeyringPK(authURL, "bad"); err == nil {
		t.Error("invalid key accepted")
	}
	if _, err := WithKeyringPK(authURL, ""); err == nil {
		t.Error("empty key accepted")
	}
}

func TestBindingNeverPrints(t *testing.T) {
	b := Binding{Code: "SECRETCODE", Nonce: "SECRETNONCE", KeyringPK: "SECRETPK", UserID: "SECRETUSER"}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "b", b, "p", &b)
	for _, s := range []string{fmt.Sprint(b), fmt.Sprintf("%v %+v %#v %v", b, b, b, &b), buf.String()} {
		if strings.Contains(s, "SECRET") {
			t.Errorf("leaked: %s", s)
		}
	}
}
