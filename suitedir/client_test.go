package suitedir

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

var secret32 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// serve answers every request with status and body; the returned func yields the last request.
func serve(t *testing.T, status int, body string) (*Client, func() *http.Request) {
	t.Helper()
	var mu sync.Mutex
	var last *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = r.Clone(context.Background())
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := &Client{Issuer: srv.URL + "/", ClientID: "kycalendar", ClientSecret: "s3:cr/t"}
	return c, func() *http.Request { mu.Lock(); defer mu.Unlock(); return last }
}

func TestAppsSendsBasicAuthAndDropsInvalidEntries(t *testing.T) {
	c, lastReq := serve(t, 200, `{"apps":[
		{"id":"kypost","name":"KyPost","url":"https://mail.example.com/api/auth/oidc/login"},
		{"id":"plain","name":"Plain","url":"http://plain.example.com"},
		{"id":"","name":"NoID","url":"https://x.example.com"},
		{"id":"noname","name":"","url":"https://x.example.com"},
		{"id":"rel","name":"Rel","url":"/relative"},
		{"id":"cred","name":"Cred","url":"https://u:p@x.example.com"}]}`)
	apps, err := c.Apps(context.Background(), "user 1")
	if err != nil {
		t.Fatal(err)
	}
	req := lastReq()
	want := App{ID: "kypost", Name: "KyPost", URL: "https://mail.example.com/api/auth/oidc/login"}
	if len(apps) != 1 || apps[0] != want {
		t.Fatalf("apps = %+v", apps)
	}
	if req.URL.Path != "/api/suite/apps" || req.URL.Query().Get("sub") != "user 1" {
		t.Fatalf("request = %s", req.URL)
	}
	if id, secret, ok := req.BasicAuth(); !ok || id != "kycalendar" || secret != "s3:cr/t" {
		t.Fatalf("basic auth = %q %q %v", id, secret, ok)
	}
}

func TestAppsWithoutSubSendsNoQuery(t *testing.T) {
	c, lastReq := serve(t, 200, `{"apps":[]}`)
	apps, err := c.Apps(context.Background(), "")
	if err != nil || len(apps) != 0 {
		t.Fatalf("apps = %v, %v", apps, err)
	}
	if req := lastReq(); req.URL.RawQuery != "" {
		t.Fatalf("query = %q", req.URL.RawQuery)
	}
}

func TestPeer(t *testing.T) {
	c, lastReq := serve(t, 200, `{"client":"kypost","url":"https://mail.example.com","secret":"`+secret32+`"}`)
	p, err := c.Peer(context.Background(), "kypost")
	if err != nil {
		t.Fatal(err)
	}
	req := lastReq()
	if p.Client != "kypost" || p.URL != "https://mail.example.com" || !bytes.Equal(p.Secret, bytes.Repeat([]byte{7}, 32)) {
		t.Fatalf("peer = %+v", p)
	}
	if req.URL.Path != "/api/suite/peer" || req.URL.Query().Get("client") != "kypost" {
		t.Fatalf("request = %s", req.URL)
	}
}

// A regioned peer is reached per org region, never at its URL for a region it lacks.
func TestPeerRegions(t *testing.T) {
	c, _ := serve(t, 200, `{"client":"kymessage","url":"https://us.chat.example.com","secret":"`+secret32+`",
		"regions":{"us":"https://us.chat.example.com","eu-central":"https://eu.chat.example.com"}}`)
	p, err := c.Peer(context.Background(), "kymessage")
	if err != nil {
		t.Fatal(err)
	}
	for region, want := range map[string]string{"eu-central": "https://eu.chat.example.com", "us": "https://us.chat.example.com", "local": "", "": ""} {
		if got, ok := p.URLFor(region); got != want || ok != (want != "") {
			t.Errorf("URLFor(%q) = %q %v", region, got, ok)
		}
	}
	if got, ok := (Peer{URL: "https://mail.example.com"}).URLFor("eu"); got != "https://mail.example.com" || !ok {
		t.Errorf("unregioned URLFor = %q %v", got, ok)
	}
	for _, regions := range []string{`{}`, `{"EU":"https://eu.example.com"}`, `{"eu":"http://eu.example.com"}`, `{"eu":""}`, `{"e":"https://eu.example.com"}`} {
		c, _ := serve(t, 200, `{"client":"kymessage","url":"https://us.chat.example.com","secret":"`+secret32+`","regions":`+regions+`}`)
		if p, err := c.Peer(context.Background(), "kymessage"); err == nil {
			t.Errorf("regions %s accepted: %+v", regions, p)
		}
	}
}

func TestStatusErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{401, `{"error":"invalid_client"}`, ErrUnauthorized},
		{404, `{"error":"no_peer"}`, ErrNoPeer},
		{404, `not found`, nil},
		{500, `{"error":"no_peer"}`, nil},
		{302, ``, nil},
	} {
		c, _ := serve(t, tc.status, tc.body)
		_, err := c.Peer(context.Background(), "kypost")
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) ||
			tc.want == nil && (errors.Is(err, ErrNoPeer) || errors.Is(err, ErrUnauthorized)) {
			t.Errorf("%d %s: err = %v", tc.status, tc.body, err)
		}
	}
	c, _ := serve(t, 401, `{"error":"invalid_client"}`)
	if _, err := c.Apps(context.Background(), ""); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("apps 401: err = %v", err)
	}
}

func TestMalformedBodiesAreErrors(t *testing.T) {
	for _, body := range []string{``, `nope`, `{}`, `{"apps":{}}`, `{"apps":[1]}`} {
		c, _ := serve(t, 200, body)
		if apps, err := c.Apps(context.Background(), ""); err == nil {
			t.Errorf("apps %q = %v, want error", body, apps)
		}
	}
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	long := base64.StdEncoding.EncodeToString(make([]byte, 33))
	for _, body := range []string{
		``, `nope`, `{}`,
		`{"client":"kypost","url":"https://m.example.com","secret":"` + short + `"}`,
		`{"client":"kypost","url":"https://m.example.com","secret":"` + long + `"}`,
		`{"client":"kypost","url":"https://m.example.com","secret":"!!not base64!!"}`,
		`{"client":"kypost","url":"http://m.example.com","secret":"` + secret32 + `"}`,
		`{"client":"kypost","url":"","secret":"` + secret32 + `"}`,
		`{"client":"kyother","url":"https://m.example.com","secret":"` + secret32 + `"}`,
	} {
		c, _ := serve(t, 200, body)
		if p, err := c.Peer(context.Background(), "kypost"); err == nil {
			t.Errorf("peer %q = %+v, want error", body, p)
		}
	}
}

func TestOversizeBodyIsRefused(t *testing.T) {
	c, _ := serve(t, 200, `{"apps":[],"pad":"`+strings.Repeat("a", maxBody)+`"}`)
	if _, err := c.Apps(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
}

func TestRedirectIsRefusedAndCredentialsNotReplayed(t *testing.T) {
	var hit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL+"/api/suite/apps", http.StatusFound))
	defer srv.Close()
	c := &Client{Issuer: srv.URL, ClientID: "a", ClientSecret: "b", HTTP: &http.Client{}}
	if _, err := c.Apps(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v", err)
	}
	if hit.Load() {
		t.Fatal("redirect was followed")
	}
}

func TestInsecureIssuerIsRefusedWithoutARequest(t *testing.T) {
	for _, issuer := range []string{
		"", "http://id.example.com", "http://localhost:8080", "ftp://127.0.0.1",
		"https://u:p@id.example.com", "https://id.example.com?x=1", "https:///nohost",
	} {
		c := &Client{Issuer: issuer, HTTP: &http.Client{Transport: failTransport{t}}}
		if _, err := c.Apps(context.Background(), ""); !errors.Is(err, ErrInsecureIssuer) {
			t.Errorf("%q: err = %v", issuer, err)
		}
	}
}

type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("request sent to %s", r.URL)
	return nil, errors.New("no")
}

func TestIssuerPathIsKept(t *testing.T) {
	var path string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(`{"apps":[]}`))
	}))
	defer srv.Close()
	c := &Client{Issuer: srv.URL + "/kyid/", HTTP: srv.Client()}
	if _, err := c.Apps(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if path != "/kyid/api/suite/apps" {
		t.Fatalf("path = %q", path)
	}
}

func TestPeopleSearch(t *testing.T) {
	c, lastReq := serve(t, 200, `{"people":[
		{"sub":"u1","name":"Alice Example","email":"alice@example.com"},
		{"sub":"","name":"NoSub","email":"x@example.com"},
		{"sub":"u3","name":"NoEmail","email":""}]}`)
	people, err := c.People(context.Background(), "me 1", "ali", 5)
	if err != nil {
		t.Fatal(err)
	}
	want := Person{Sub: "u1", Name: "Alice Example", Email: "alice@example.com"}
	if len(people) != 1 || people[0] != want {
		t.Fatalf("people = %+v", people)
	}
	req := lastReq()
	q := req.URL.Query()
	if req.URL.Path != "/api/suite/people" || q.Get("sub") != "me 1" || q.Get("q") != "ali" ||
		q.Get("limit") != "5" || q.Has("email") {
		t.Fatalf("request = %s", req.URL)
	}
	if id, _, ok := req.BasicAuth(); !ok || id != "kycalendar" {
		t.Fatal("no basic auth")
	}
	if _, err := c.People(context.Background(), "me", "ali", 0); err != nil {
		t.Fatal(err)
	}
	if lastReq().URL.Query().Has("limit") {
		t.Fatal("limit 0 was sent")
	}
}

func TestResolve(t *testing.T) {
	c, lastReq := serve(t, 200, `{"people":[{"sub":"u1","name":"A","email":"a@example.com"}]}`)
	people, err := c.Resolve(context.Background(), "me", []string{"a@example.com", "B@example.com"})
	if err != nil || len(people) != 1 || people[0].Sub != "u1" {
		t.Fatalf("people = %+v, %v", people, err)
	}
	q := lastReq().URL.Query()
	if got := q["email"]; len(got) != 2 || got[0] != "a@example.com" || got[1] != "B@example.com" || q.Has("q") {
		t.Fatalf("query = %v", q)
	}

	c = &Client{Issuer: "https://id.example.com", HTTP: &http.Client{Transport: failTransport{t}}}
	if people, err := c.Resolve(context.Background(), "me", nil); err != nil || people == nil || len(people) != 0 {
		t.Fatalf("no emails = %v, %v", people, err)
	}
	if _, err := c.People(context.Background(), "", "ali", 0); err == nil {
		t.Fatal("empty sub accepted")
	}
	if _, err := c.Resolve(context.Background(), "", []string{"a@example.com"}); err == nil {
		t.Fatal("empty sub accepted")
	}
}

func TestPeopleErrorsAndMalformedBodies(t *testing.T) {
	for _, body := range []string{``, `nope`, `{}`, `{"people":{}}`, `{"people":[1]}`} {
		c, _ := serve(t, 200, body)
		if p, err := c.People(context.Background(), "me", "ali", 0); err == nil {
			t.Errorf("people %q = %v, want error", body, p)
		}
	}
	c, _ := serve(t, 401, `{"error":"invalid_client"}`)
	if _, err := c.Resolve(context.Background(), "me", []string{"a@example.com"}); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("401: err = %v", err)
	}
	c, _ = serve(t, 400, `{"error":"invalid_request"}`)
	if _, err := c.People(context.Background(), "me", "a", 0); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Errorf("400: err = %v", err)
	}
	c, _ = serve(t, 200, `{"people":[],"pad":"`+strings.Repeat("a", maxBody)+`"}`)
	if _, err := c.People(context.Background(), "me", "ali", 0); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("oversize: err = %v", err)
	}
}

func TestPeopleRedirectRefusedAndErrorCarriesNoQuery(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("https://elsewhere.example/", http.StatusFound))
	defer srv.Close()
	c := &Client{Issuer: srv.URL, ClientID: "a", ClientSecret: "b"}
	_, err := c.Resolve(context.Background(), "secret-sub", []string{"alice@example.com"})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v", err)
	}
	srv.Close()
	_, err2 := c.People(context.Background(), "secret-sub", "alice", 0)
	for _, e := range []error{err, err2} {
		if e == nil || strings.Contains(e.Error(), "secret-sub") || strings.Contains(e.Error(), "alice") {
			t.Fatalf("error leaks the query: %v", e)
		}
	}
	c.Issuer = "http://id.example.com"
	if _, err := c.People(context.Background(), "me", "ali", 0); !errors.Is(err, ErrInsecureIssuer) {
		t.Fatalf("insecure issuer: err = %v", err)
	}
}

func TestGroupsValidatesEntries(t *testing.T) {
	c, lastReq := serve(t, 200, `{"groups":[
		{"id":"g1","name":"Sales","slug":"sales","state":"active","members":["u1","u2"]},
		{"id":"g2","name":"Old","slug":"old","state":"archived","members":["leaked"]},
		{"id":"g1","name":"Dup","slug":"dup","state":"active","members":[]},
		{"id":"","name":"NoID","slug":"x","state":"active","members":[]},
		{"id":"g3","name":"","slug":"x","state":"active","members":[]},
		{"id":"g4","name":"Bad slug","slug":"Bad Slug","state":"active","members":[]},
		{"id":"g5","name":"Odd","slug":"odd","state":"deleted","members":[]},
		{"id":"g6","name":"No members","slug":"nm","state":"active"},
		{"id":"g7","name":"Empty sub","slug":"es","state":"active","members":[""]}]}`)
	groups, err := c.Groups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || groups[0].ID != "g1" || len(groups[0].Members) != 2 ||
		groups[1].ID != "g2" || groups[1].State != GroupArchived || len(groups[1].Members) != 0 {
		t.Fatalf("groups = %+v", groups)
	}
	if req := lastReq(); req.URL.Path != "/api/suite/groups" || req.URL.RawQuery != "" {
		t.Fatalf("request = %s", req.URL)
	}
}

func TestGroupsErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{{401, `{"error":"invalid_client"}`, ErrUnauthorized}, {200, `{}`, nil}, {500, `{}`, nil}} {
		client, _ := serve(t, c.status, c.body)
		groups, err := client.Groups(context.Background())
		if err == nil || groups != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Fatalf("%d %s: %v %v", c.status, c.body, groups, err)
		}
	}
	big, _ := serve(t, 200, `{"groups":[`+strings.Repeat(" ", maxGroupsBody)+`]}`)
	if _, err := big.Groups(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize: %v", err)
	}
}

func TestOrgGroupsSendsTheOrg(t *testing.T) {
	c, lastReq := serve(t, 200, `{"groups":[{"id":"g1","name":"Sales","slug":"sales","state":"active","members":["u1"]},{"id":"g2","name":"","slug":"x","state":"active","members":[]}]}`)
	groups, err := c.OrgGroups(context.Background(), "org a")
	if err != nil || len(groups) != 1 || groups[0].ID != "g1" {
		t.Fatalf("groups = %+v, %v", groups, err)
	}
	if req := lastReq(); req.URL.Path != "/api/suite/groups" || req.URL.RawQuery != "org_id=org+a" {
		t.Fatalf("request = %s", req.URL)
	}
	unknown, _ := serve(t, 404, `{"error":"unknown_org"}`)
	if groups, err := unknown.OrgGroups(context.Background(), "org-x"); err == nil || groups != nil {
		t.Fatalf("unknown org: %v %v", groups, err)
	}
}

func TestOrgGroupsWithoutOrgSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	c := &Client{Issuer: srv.URL, ClientID: "kydrive", ClientSecret: "s"}
	if _, err := c.OrgGroups(context.Background(), ""); err == nil || hits.Load() != 0 {
		t.Fatalf("err %v, requests %d", err, hits.Load())
	}
}

// suitePages serves a directory feed from pages keyed by the request query.
func suitePages(t *testing.T, feed string, pages map[string]string) (*Client, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		body, ok := pages[r.URL.RawQuery]
		if r.URL.Path != "/api/suite/"+feed || !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &Client{Issuer: srv.URL, ClientID: "kypost", ClientSecret: "s"}, &queries
}

func TestOrgsFollowsPagesFromSince(t *testing.T) {
	c, queries := suitePages(t, "orgs", map[string]string{
		"limit=500&since=4":    `{"orgs":[{"id":"a","status":"active","revision":5,"home_region":"eu-central","enabled":true,"quotas":{"storage_gb":5},"memberSendPerHour":12,"memberRecipientsPerDay":34}],"next":"5.a"}`,
		"cursor=5.a&limit=500": `{"orgs":[{"id":"b","status":"deleted","revision":7,"enabled":false,"quotas":{}}],"next":"7.b"}`,
		"cursor=7.b&limit=500": `{"orgs":[]}`,
	})
	orgs, next, err := c.Orgs(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if next != 7 || len(orgs) != 2 || orgs[0].ID != "a" || orgs[0].HomeRegion != "eu-central" || orgs[1].HomeRegion != "" || !orgs[0].Enabled || string(orgs[0].Quotas) != `{"storage_gb":5}` || orgs[1].Status != OrgDeleted {
		t.Fatalf("orgs %+v next %d", orgs, next)
	}
	if orgs[0].MemberSendPerHour != 12 || orgs[0].MemberRecipientsPerDay != 34 ||
		orgs[1].MemberSendPerHour != 0 || orgs[1].MemberRecipientsPerDay != 0 {
		t.Fatalf("send entitlements: %+v", orgs)
	}
	if len(*queries) != 3 {
		t.Fatalf("queries %q", *queries)
	}
}

// The export field is one org's own: whatever it holds, the other fields and orgs stay as
// they are, and an answer from a KyIdentity without it reads as before.
func TestOrgsExport(t *testing.T) {
	const org = `{"id":"%s","status":"%s","revision":%d,"home_region":"eu-central","enabled":true,"quotas":{"storage_gb":5},"memberSendPerHour":12%s}`
	for _, tc := range []struct {
		name, field string
		want        OptIn
	}{
		{"missing", ``, false},
		{"true", `,"export":true`, true},
		{"false", `,"export":false`, false},
		{"null", `,"export":null`, false},
		{"text", `,"export":"true"`, false},
		{"number", `,"export":1`, false},
		{"object", `,"export":{"export":true}`, false},
		{"list", `,"export":[true]`, false},
		{"last of two", `,"export":true,"export":"no"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := `{"orgs":[` + fmt.Sprintf(org, "a", OrgSuspended, 5, tc.field) + `,` +
				fmt.Sprintf(org, "b", OrgSuspended, 6, `,"export":true`) + `,` + fmt.Sprintf(org, "c", OrgActive, 7, ``) + `]}`
			c, _ := suitePages(t, "orgs", map[string]string{"limit=500&since=0": page})
			orgs, next, err := c.Orgs(context.Background(), 0)
			if err != nil || next != 7 || len(orgs) != 3 {
				t.Fatalf("orgs %+v next %d err %v", orgs, next, err)
			}
			want := []Org{
				{ID: "a", Status: OrgSuspended, Revision: 5, Export: tc.want},
				{ID: "b", Status: OrgSuspended, Revision: 6, Export: true},
				{ID: "c", Status: OrgActive, Revision: 7},
			}
			for i := range want {
				want[i].HomeRegion, want[i].Enabled, want[i].Quotas, want[i].MemberSendPerHour = "eu-central", true, json.RawMessage(`{"storage_gb":5}`), 12
			}
			if !reflect.DeepEqual(orgs, want) {
				t.Fatalf("got  %+v\nwant %+v", orgs, want)
			}
		})
	}
}

// KyPost decodes the feed itself, with Org embedded beside its own fields.
func TestOrgExportInACallersOwnType(t *testing.T) {
	var listed struct {
		Org
		Own int `json:"own"`
	}
	if err := json.Unmarshal([]byte(`{"id":"a","own":3,"export":"yes","revision":4}`), &listed); err != nil || listed.ID != "a" || listed.Own != 3 || listed.Revision != 4 || listed.Export {
		t.Fatalf("listed %+v err %v", listed, err)
	}
	// An org without it is written as before.
	if raw, err := json.Marshal(Org{ID: "a", Quotas: json.RawMessage(`{}`)}); err != nil || strings.Contains(string(raw), "export") {
		t.Fatalf("%s %v", raw, err)
	}
}

func TestOrgsNothingChangedKeepsSince(t *testing.T) {
	c, _ := suitePages(t, "orgs", map[string]string{"limit=500&since=9": `{"orgs":[]}`})
	orgs, next, err := c.Orgs(context.Background(), 9)
	if err != nil || len(orgs) != 0 || next != 9 {
		t.Fatalf("orgs %v next %d err %v", orgs, next, err)
	}
}

// A malformed entry fails the call, so the app never moves past an org it did not apply.
func TestOrgsRefusesMalformedEntries(t *testing.T) {
	for _, entry := range []string{
		`{"id":"","status":"active","revision":5,"quotas":{}}`,
		`{"id":"a","status":"paused","revision":5,"quotas":{}}`,
		`{"id":"a","status":"active","revision":1,"quotas":{}}`,
		`{"id":"a","status":"active","revision":5,"quotas":[]}`,
		`{"id":"a","status":"active","revision":5}`,
		`{"id":"a","status":"active","revision":5,"home_region":"EU","quotas":{}}`,
		`{"id":"a","status":"active","revision":5,"home_region":"e","quotas":{}}`,
	} {
		c, _ := suitePages(t, "orgs", map[string]string{"limit=500&since=1": `{"orgs":[` + entry + `]}`})
		if orgs, next, err := c.Orgs(context.Background(), 1); err == nil || orgs != nil || next != 1 {
			t.Errorf("%s: orgs %v next %d err %v", entry, orgs, next, err)
		}
	}
	c, _ := suitePages(t, "orgs", map[string]string{"limit=500&since=0": `{"orgs":[
		{"id":"a","status":"active","revision":6,"quotas":{}},{"id":"b","status":"active","revision":5,"quotas":{}}]}`})
	if _, _, err := c.Orgs(context.Background(), 0); err == nil {
		t.Error("revisions out of order accepted")
	}
	c, queries := suitePages(t, "orgs", map[string]string{"limit=500&since=0": `{}`, "limit=500&since=-1": `{"orgs":[]}`})
	if _, _, err := c.Orgs(context.Background(), 0); err == nil {
		t.Error("a body without orgs accepted")
	}
	if _, _, err := c.Orgs(context.Background(), -1); err == nil || len(*queries) != 1 {
		t.Errorf("negative since: err %v, queries %q", err, *queries)
	}
}

// A single-tenant KyIdentity has no orgs route.
func TestOrgsOnSingleTenantIsAnError(t *testing.T) {
	c, _ := suitePages(t, "orgs", map[string]string{})
	if _, _, err := c.Orgs(context.Background(), 0); err == nil || !strings.Contains(err.Error(), "status 404") {
		t.Fatalf("err %v", err)
	}
}

// A server repeating its cursor cannot hold the client in a loop, and the call fails so
// since does not move past orgs it never listed.
func TestOrgsStopsOnARepeatedCursor(t *testing.T) {
	c, queries := suitePages(t, "orgs", map[string]string{
		"limit=500&since=0":    `{"orgs":[{"id":"a","status":"active","revision":1,"quotas":{}}],"next":"1.a"}`,
		"cursor=1.a&limit=500": `{"orgs":[{"id":"b","status":"active","revision":2,"quotas":{}}],"next":"1.a"}`,
	})
	orgs, next, err := c.Orgs(context.Background(), 0)
	if err == nil || orgs != nil || next != 0 || len(*queries) != 2 {
		t.Fatalf("orgs %v next %d err %v queries %q", orgs, next, err, *queries)
	}
}

// Cut short at the page bound, Orgs resumes before the last revision, so an org sharing it
// on the next page is not skipped.
func TestOrgsCutShortResumesBeforeTheLastRevision(t *testing.T) {
	defer func(n int) { maxOrgPages = n }(maxOrgPages)
	maxOrgPages = 1
	c, _ := suitePages(t, "orgs", map[string]string{
		"limit=500&since=0": `{"orgs":[{"id":"a","status":"active","revision":3,"quotas":{}},{"id":"b","status":"active","revision":4,"quotas":{}}],"next":"4.b"}`,
	})
	orgs, next, err := c.Orgs(context.Background(), 0)
	if err != nil || len(orgs) != 2 || next != 3 {
		t.Fatalf("orgs %v next %d err %v", orgs, next, err)
	}
}

// When every page holds one revision there is nowhere safe to resume, so the call fails
// rather than returning the same since forever.
func TestOrgsCutShortWithinOneRevisionFails(t *testing.T) {
	defer func(n int) { maxOrgPages = n }(maxOrgPages)
	maxOrgPages = 1
	c, _ := suitePages(t, "orgs", map[string]string{
		"limit=500&since=0": `{"orgs":[{"id":"a","status":"active","revision":1,"quotas":{}}],"next":"1.a"}`,
	})
	if orgs, next, err := c.Orgs(context.Background(), 0); err == nil || orgs != nil || next != 0 {
		t.Fatalf("orgs %v next %d err %v", orgs, next, err)
	}
}
