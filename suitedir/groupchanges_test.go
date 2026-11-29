package suitedir

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

const (
	orgA = "0b6d3c1e-8f2a-4c11-9d3e-5a7b2c4d6e8f"
	orgB = "1c7e4d2f-9a3b-4d22-8e4f-6b8c3d5e7f90"
)

func groupRow(org, id, state string, rev int, members ...string) string {
	m := `"` + strings.Join(members, `","`) + `"`
	if len(members) == 0 {
		m = ""
	}
	return `{"org_id":"` + org + `","id":"` + id + `","name":"Team ` + id + `","slug":"team-` + id + `","state":"` + state + `","members":[` + m + `],"revision":` + strconv.Itoa(rev) + `}`
}

// One page per call, from "" (since=0), then the stored position as a cursor; the position
// is the last entry, and an empty page keeps the one asked for.
func TestGroupChangesPagesFromAPosition(t *testing.T) {
	c, queries := suitePages(t, "groups", map[string]string{
		"limit=2&since=0":                           `{"groups":[` + groupRow(orgA, "a", "active", 11, "s1", "s2") + `,` + groupRow(orgB, "b", "archived", 12) + `],"next":"12.b"}`,
		"cursor=12.b&limit=2":                       `{"groups":[` + groupRow(orgA, "c", "active", 13, "s3") + `]}`,
		"cursor=13.c&limit=2":                       `{"groups":[]}`,
		"limit=500&restore_generation=gen&since=40": `{"groups":[],"restore_generation":"gen"}`,
	})
	ctx := context.Background()
	p, err := c.GroupChanges(ctx, "", "", 2)
	if err != nil || len(p.Groups) != 2 || !p.More || p.Position != "12.b" || p.Groups[0].OrgID != orgA || p.Groups[1].OrgID != orgB ||
		strings.Join(p.Groups[0].Members, ",") != "s1,s2" || p.Groups[1].Members == nil || p.Groups[0].Revision != 11 {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = c.GroupChanges(ctx, p.Position, "", 2)
	if err != nil || len(p.Groups) != 1 || p.More || p.Position != "13.c" {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = c.GroupChanges(ctx, p.Position, "", 2)
	if err != nil || len(p.Groups) != 0 || p.More || p.Position != "13.c" {
		t.Fatalf("%+v %v", p, err)
	}
	// A bare revision is since; the generation is sent and returned.
	p, err = c.GroupChanges(ctx, "40", "gen", 0)
	if err != nil || p.Position != "40" || p.RestoreGeneration != "gen" {
		t.Fatalf("%+v %v", p, err)
	}
	if len(*queries) != 4 {
		t.Fatalf("queries %q", *queries)
	}
}

// Any malformed entry fails the page, so a stored position never passes a group the app
// did not apply.
func TestGroupChangesRefusesMalformedPages(t *testing.T) {
	for name, body := range map[string]string{
		"no list":          `{}`,
		"bad org":          `{"groups":[` + groupRow("not-a-uuid", "a", "active", 11, "s") + `]}`,
		"no id":            `{"groups":[` + groupRow(orgA, "", "active", 11, "s") + `]}`,
		"bad state":        `{"groups":[` + groupRow(orgA, "a", "gone", 11, "s") + `]}`,
		"empty member":     `{"groups":[` + groupRow(orgA, "a", "active", 11, "") + `]}`,
		"archived members": `{"groups":[` + groupRow(orgA, "a", "archived", 11, "s") + `]}`,
		"null members":     `{"groups":[{"org_id":"` + orgA + `","id":"a","name":"A","slug":"a","state":"active","members":null,"revision":11}]}`,
		"not after since":  `{"groups":[` + groupRow(orgA, "a", "active", 10, "s") + `]}`,
		"out of order":     `{"groups":[` + groupRow(orgA, "b", "active", 12, "s") + `,` + groupRow(orgA, "a", "active", 12, "s") + `]}`,
		"repeated":         `{"groups":[` + groupRow(orgA, "a", "active", 12, "s") + `,` + groupRow(orgA, "a", "active", 12, "s") + `]}`,
		"next not last":    `{"groups":[` + groupRow(orgA, "a", "active", 12, "s") + `],"next":"99.z"}`,
		"next when empty":  `{"groups":[],"next":"10.a"}`,
		"over the limit":   `{"groups":[` + groupRow(orgA, "a", "active", 11, "s") + `,` + groupRow(orgA, "b", "active", 12, "s") + `,` + groupRow(orgA, "c", "active", 13, "s") + `]}`,
	} {
		c, _ := suitePages(t, "groups", map[string]string{"limit=2&since=10": body})
		if p, err := c.GroupChanges(context.Background(), "10", "", 2); err == nil {
			t.Errorf("%s: accepted %+v", name, p)
		}
	}
	c, queries := suitePages(t, "groups", nil)
	for _, bad := range []string{"-1", "x", "1.", "01", "1." + strings.Repeat("a", 65)} {
		if _, err := c.GroupChanges(context.Background(), bad, "", 0); err == nil {
			t.Errorf("position %q accepted", bad)
		}
	}
	for _, limit := range []int{-1, 501} {
		if _, err := c.GroupChanges(context.Background(), "", "", limit); err == nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
	if len(*queries) != 0 {
		t.Fatalf("sent %q", *queries)
	}
}

// After a KyIdentity restore the answer is ErrResync with the new generation.
func TestGroupChangesResync(t *testing.T) {
	c, _ := serve(t, 409, `{"error":"org_resync_required","restore_generation":"g2"}`)
	_, err := c.GroupChanges(context.Background(), "5.a", "g1", 0)
	var r *ResyncError
	if !errors.Is(err, ErrResync) || !errors.As(err, &r) || r.Generation != "g2" {
		t.Fatalf("%v", err)
	}
	// Any other 409 is a plain error.
	c, _ = serve(t, 409, `{"error":"other"}`)
	if _, err := c.GroupChanges(context.Background(), "5.a", "", 0); err == nil || errors.Is(err, ErrResync) {
		t.Fatalf("%v", err)
	}
	// A single-tenant KyIdentity has no feed.
	c, _ = serve(t, 404, `{"error":"not_found"}`)
	if _, err := c.GroupChanges(context.Background(), "", "", 0); err == nil {
		t.Fatal("404 accepted")
	}
}
