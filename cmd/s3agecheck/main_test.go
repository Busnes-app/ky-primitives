package main

import (
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
)

// store is a one-bucket S3 server that looks only at the date of a signature. The fields make it
// misbehave in one way at a time.
type store struct {
	sync.Mutex
	objects        map[string]time.Time
	limit          time.Duration // older signatures get status
	status         int
	storesRefused  bool
	refusesLateKey bool
	keepsObjects   bool
	clock          time.Duration
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	signed, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	tooOld := s.limit > 0 && time.Since(signed) > s.limit
	if tooOld || (s.refusesLateKey && r.Method == http.MethodPut && strings.HasSuffix(key, "/late")) {
		if s.storesRefused {
			s.objects[key] = time.Now()
		}
		w.WriteHeader(s.status)
		return
	}
	switch {
	case r.Method == http.MethodPut:
		_, _ = io.Copy(io.Discard, r.Body)
		s.objects[key] = time.Now().Add(s.clock)
	case r.Method == http.MethodHead:
		at, ok := s.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", "10")
		w.Header().Set("Last-Modified", at.UTC().Format(http.TimeFormat))
	case r.Method == http.MethodDelete:
		if !s.keepsObjects {
			delete(s.objects, key)
		}
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Query().Has("versions"):
		type version struct {
			Key, VersionId, LastModified string
			IsLatest                     bool
			Size                         int64
		}
		page := struct {
			XMLName     xml.Name `xml:"ListVersionsResult"`
			IsTruncated bool
			Version     []version
		}{}
		for k, at := range s.objects {
			if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
				page.Version = append(page.Version, version{Key: k, VersionId: "null", LastModified: at.UTC().Format(time.RFC3339), IsLatest: true, Size: 10})
			}
		}
		_ = xml.NewEncoder(w).Encode(page)
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func TestCheckAnswersOnlyForTheAgeOfTheSignature(t *testing.T) {
	const fifteen = 15 * time.Minute
	for name, test := range map[string]struct {
		server *store
		code   int
		text   string
	}{
		"refused":                    {&store{limit: fifteen, status: 403}, 0, ""},
		"accepted":                   {&store{}, 1, "ACCEPTED"},
		"limit above 20 minutes":     {&store{limit: 30 * time.Minute, status: 403}, 1, "ACCEPTED"},
		"refused yet stored":         {&store{limit: fifteen, status: 403, storesRefused: true}, 1, "stored the object"},
		"failed for another reason":  {&store{limit: fifteen, status: 500}, 2, "another reason"},
		"key refused at any age":     {&store{refusesLateKey: true, status: 403}, 2, "signed now failed too"},
		"everything refused":         {&store{limit: time.Nanosecond, status: 403}, 2, "signed now failed"},
		"provider clock 10 min slow": {&store{limit: fifteen, status: 403, clock: -10 * time.Minute}, 2, "clock"},
	} {
		t.Run(name, func(t *testing.T) {
			s := test.server
			s.objects = map[string]time.Time{"other/keep": time.Now()}
			server := httptest.NewTLSServer(s)
			defer server.Close()
			cfg := s3.Config{Endpoint: server.URL, Bucket: "bucket", AccessKey: "a", SecretKey: "b", HTTP: server.Client()}
			err := check(t.Context(), cfg, "tests/", time.Now)
			if got := exitCode(err); got != test.code || (test.text != "" && !strings.Contains(err.Error(), test.text)) {
				t.Fatalf("exit code %d, %v", got, err)
			}
			if _, kept := s.objects["other/keep"]; !kept || len(s.objects) != 1 {
				t.Fatalf("objects afterwards: %v", s.objects)
			}
		})
	}
}

func TestCheckRefusesUnsafeInput(t *testing.T) {
	cfg := s3.Config{Endpoint: "https://s3.example.test", Bucket: "bucket", AccessKey: "a", SecretKey: "b"}
	for _, prefix := range []string{"", "/", "tests", "/tests/"} {
		if err := check(t.Context(), cfg, prefix, time.Now); err == nil || !strings.Contains(err.Error(), "prefix") {
			t.Errorf("prefix %q: %v", prefix, err)
		}
	}
	if err := check(t.Context(), s3.Config{}, "tests/", time.Now); err == nil || exitCode(err) != 2 {
		t.Error("empty configuration", err)
	}
}

// The disposable signature-checking server of s3's integration test, through a TLS proxy. It is
// never a live store. This proves that the old signature is valid apart from its age.
func TestCheckAgainstVersionedServer(t *testing.T) {
	endpoint := os.Getenv("KY_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set KY_TEST_S3_* for the disposable versioned S3 fixture")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("integration fixture must be loopback HTTP, never a live store")
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(u))
	defer proxy.Close()
	cfg := s3.Config{Endpoint: proxy.URL, Bucket: os.Getenv("KY_TEST_S3_BUCKET"), AccessKey: os.Getenv("KY_TEST_S3_ACCESS_KEY"), SecretKey: os.Getenv("KY_TEST_S3_SECRET_KEY"), HTTP: proxy.Client()}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := check(ctx, cfg, "tests/", time.Now); err != nil {
		t.Fatal(err)
	}
	c, err := s3.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := c.ListObjectVersions(ctx, "tests/", s3.VersionCursor{}); err != nil || len(page.Objects) != 0 {
		t.Fatal("the check left objects", page, err)
	}
}
