package ssoroute

import (
	"net/url"
	"strings"
	"testing"
	"unicode"
)

func TestSafeReturnPath(t *testing.T) {
	for _, raw := range []string{"/", "/app/inbox?q=hello%20world#latest", "/calendário/明日", "/calendar?q=https://example.test", "/" + strings.Repeat("a", 2047)} {
		if path, ok := SafeReturnPath(raw); !ok || path != raw {
			t.Errorf("SafeReturnPath(%q) = %q, %v; want unchanged", raw, path, ok)
		}
	}
	for _, raw := range []string{
		"", "app", "https://example.test", "javascript:noop", "//example.test", "/\\example.test", "/app\\inbox",
		"/%2Fapp", "/app%2Finbox", "/%5capp", "/%00", "/%0d%0a", "/%7f", "/%C2%85", "/x\x00", "/x\r\n",
		"/x?y=%2f", "/x#%5C", "/%252f", "/%25%35c", "/%2530", "/%", "/%zz", "/%ff", "/\xff", "/a b",
		"/" + strings.Repeat("a", 2048),
	} {
		if path, ok := SafeReturnPath(raw); ok || path != "/" {
			t.Errorf("SafeReturnPath(%q) = %q, %v; want safe default", raw, path, ok)
		}
	}
}

func FuzzSafeReturnPath(f *testing.F) {
	for _, seed := range []string{"/path?q=a%20b", "//example.test", "/%252fexample.test", "/%5c", "/%C2%85", "/明日"} {
		f.Add(seed)
	}
	base := &url.URL{Scheme: "https", Host: "app.example.test"}
	f.Fuzz(func(t *testing.T, raw string) {
		safe, ok := SafeReturnPath(raw)
		if !ok {
			if safe != "/" {
				t.Fatalf("unsafe default %q", safe)
			}
			return
		}
		ref, err := url.Parse(safe)
		if err != nil || base.ResolveReference(ref).Host != base.Host {
			t.Fatalf("accepted non-local reference %q", safe)
		}
		decoded, err := url.PathUnescape(safe)
		if err != nil || strings.ContainsAny(decoded, "\\%") || strings.ContainsFunc(decoded, unicode.IsControl) ||
			strings.HasPrefix(decoded, "//") || len(safe) > 2048 || safe != raw {
			t.Fatalf("accepted unsafe location %q", safe)
		}
	})
}

func TestWithLoginHint(t *testing.T) {
	const authorizationURL = "https://id.example.test/authorize?state=keep%2Bme&login_hint=old&login_hint=other"
	const hint = "name+tag&state=replace@bücher.example"
	result, err := WithLoginHint(authorizationURL, hint)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(result)
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); u.Host != "id.example.test" || u.Path != "/authorize" || q.Get("state") != "keep+me" ||
		len(q["login_hint"]) != 1 || q.Get("login_hint") != hint {
		t.Fatalf("unexpected authorization URL: %s", result)
	}
	if result, err := WithLoginHint(authorizationURL, ""); err != nil || result != authorizationURL {
		t.Fatalf("empty hint changed URL: %q, %v", result, err)
	}
	for _, tc := range []struct{ endpoint, hint string }{
		{"//id.example.test/authorize", "person@example.test"},
		{"https:///authorize", "person@example.test"},
		{"http://id.example.test/authorize", "person@example.test"},
		{"https://user@id.example.test/authorize", "person@example.test"},
		{"https://id.example.test/authorize#fragment", "person@example.test"},
		{"https://id.example.test/authorize?state=%zz", "person@example.test"},
		{authorizationURL, strings.Repeat("x", 255)},
		{authorizationURL, "person\r\n@example.test"},
		{authorizationURL, "\xff"},
	} {
		if result, err := WithLoginHint(tc.endpoint, tc.hint); err == nil || result != "" {
			t.Errorf("WithLoginHint(%q, %q) = %q, %v; want rejection", tc.endpoint, tc.hint, result, err)
		}
	}
	if _, err := WithLoginHint("http://127.0.0.1:8080/authorize", strings.Repeat("x", 254)); err != nil {
		t.Fatal(err)
	}
}
