package ssoroute

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecide(t *testing.T) {
	domains := []string{"EXAMPLE.test.", "other.test", "bücher.test", "xn--fa-hia.test"}
	for _, tc := range []struct {
		email string
		want  Route
	}{
		{"known@Example.Test.", SSO},
		{"unknown+tag@example.test", SSO},
		{"名字@example.test", SSO},
		{"user@other.test", SSO},
		{"user@notexample.test", Password},
		{"user@sub.example.test", Password},
		{"user@example.test.other.test", Password},
		{"name <user@example.test>", Password},
		{"\"quoted\"@example.test", Password},
		{"user@example.test(comment)", Password},
		{"user..dot@example.test", Password},
		{"user@example.test..", Password},
		{"user＠example.test", Password},
		{"user@exаmple.test", Password}, // Cyrillic а
		{"user@ｅxample.test", SSO},
		{"user@bücher.test", SSO},
		{"user@XN--BCHER-KVA.test.", SSO},
		{"user@BÜCHER。test．", SSO},
		{"user@faß.test", SSO},
		{"user@fass.test", Password},
		{"user@xn--abc-.test", Password},
		{"user@-bad.test", Password},
		{"user@..", Password},
		{"user@example.test\n", Password},
		{"user@evil.test@example.test", Password},
		{"user@", Password},
		{"@example.test", Password},
		{"user", Password},
		{"\xff@example.test", Password},
		{strings.Repeat("a", 65) + "@example.test", Password},
	} {
		if got := Decide(tc.email, domains); got != tc.want {
			t.Errorf("Decide(%q) = %v; want %v", tc.email, got, tc.want)
		}
	}
	if got := Decide("user@example.test", nil); got != Password {
		t.Errorf("nil SSO domains selected %v", got)
	}
}

func TestDecideConfusables(t *testing.T) {
	const cyrillic = "аррӏе.test"
	if got := Decide("user@"+cyrillic, []string{"apple.test"}); got != Password {
		t.Fatal("confusable domain matched a different domain")
	}
	if got := Decide("user@"+cyrillic, []string{cyrillic}); got != SSO {
		t.Fatal("an exact, valid single-script domain did not match itself")
	}
}

func TestDecideRejectsInvalidConfiguredDomains(t *testing.T) {
	for _, domain := range []string{
		"", ".", ".test", "example..test", "example.test..", "-bad.test", "bad-.test", "ab--cd.test",
		"bad_label.test", "user@other.test", "[192.0.2.1]", "xn--abc-.test", "xn--.test", "a‍b.test",
		"example.test\n", "example .test", "\xff.test", "1א.test", "exаmple.test", "xn--exmple-4nf.test",
		strings.Repeat("a", 64) + ".test", strings.Repeat("ü", 60) + ".test",
	} {
		if got := Decide("user@"+domain, []string{domain}); got != Password {
			t.Errorf("invalid domain %q routed to SSO", domain)
		}
	}
}

func TestDomainAndMailboxLimits(t *testing.T) {
	label := strings.Repeat("a", 63)
	domain := strings.Repeat(label+".", 3) + strings.Repeat("b", 61)
	if got := normalizeDomain(domain + "."); got != domain {
		t.Fatal("rejected a 253-byte DNS name")
	}
	if got := normalizeDomain(domain + "b"); got != "" {
		t.Fatal("accepted a 254-byte DNS name")
	}
	domain = strings.Repeat(label+".", 2) + strings.Repeat("b", 61)
	local := strings.Repeat("u", 65)
	if got := Decide(local[:64]+"@"+domain+".", []string{domain}); got != SSO {
		t.Fatal("rejected a 254-byte canonical mailbox")
	}
	if got := Decide(local[:64]+"@"+domain+"b", []string{domain + "b"}); got != Password {
		t.Fatal("accepted a 255-byte canonical mailbox")
	}
}

func TestWriteRoute(t *testing.T) {
	for _, tc := range []struct{ email, body string }{
		{"known@suite.test", "{\"route\":\"sso\"}\n"},
		{"unknown+tag@SUITE.test.", "{\"route\":\"sso\"}\n"},
		{"known@local.test", "{\"route\":\"password\"}\n"},
		{"unknown@local.test", "{\"route\":\"password\"}\n"},
		{"malformed", "{\"route\":\"password\"}\n"},
		{"known@suіte.test", "{\"route\":\"password\"}\n"},
	} {
		w := httptest.NewRecorder()
		if err := WriteRoute(w, Decide(tc.email, []string{"suite.test"})); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusOK || w.Body.String() != tc.body || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("route for %q = %d, %q, %v", tc.email, w.Code, w.Body, w.Header())
		}
	}
}

func FuzzDecide(f *testing.F) {
	for _, seed := range [][2]string{
		{"test@Ｅxample.test.", "example.test"}, {"test@bücher.test", "xn--bcher-kva.test"},
		{"test@exаmple.test", "exаmple.test"}, {"test@xn--.test", "xn--.test"}, {"\xff", "example.test"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, email, configured string) {
		if Decide(email, nil) != Password {
			t.Fatal("SSO selected without configuration")
		}
		local, raw, _ := strings.Cut(email, "@")
		canonical := normalizeDomain(raw)
		got := Decide(email, []string{configured})
		if got == SSO && (canonical == "" || canonical != normalizeDomain(configured)) {
			t.Fatal("SSO selected without an exact domain match")
		}
		if canonical != "" && Decide(local+"@"+canonical, []string{configured}) != got {
			t.Fatal("domain spelling changed the route")
		}
	})
}
