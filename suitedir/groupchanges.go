package suitedir

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// GroupChange is a suite group of one org, as GroupChanges lists it: a full snapshot of the
// entry Groups would give, and the install-wide revision of its last change.
type GroupChange struct {
	OrgID string `json:"org_id"`
	Group
	Revision int64 `json:"revision"`
}

// GroupPage is one page of GroupChanges.
type GroupPage struct {
	Groups []GroupChange
	// Position is where the next call starts: store it only once every group of this page
	// is applied. It is the position asked for when the page is empty.
	Position string
	// More is a full page: call again from Position now.
	More bool
	// RestoreGeneration is "" until KyIdentity is restored. Pass it with every later call.
	RestoreGeneration string
}

// ResyncError is a 409 org_resync_required: KyIdentity was restored after the position was
// taken. Reapply every group from position "" with Generation, as after Orgs' reset.
type ResyncError struct{ Generation string }

func (e *ResyncError) Error() string {
	return "suitedir: groups: resync required after a KyIdentity restore"
}

// ErrResync matches a *ResyncError with errors.Is.
var ErrResync = errors.New("suitedir: groups: resync required after a KyIdentity restore")

func (e *ResyncError) Is(target error) bool { return target == ErrResync }

// maxGroupChangesBody bounds one page: 500 groups with their member subjects.
const maxGroupChangesBody = 16 << 20

// GroupChanges lists one page of the calling app's suite groups that changed after position
// ("" for all), across every org Orgs lists, in revision order, on a multi-tenant
// KyIdentity (a single-tenant one answers 404). limit is 1 to 500, or 0 for 500. Any
// malformed entry fails the whole page, so a stored position never passes a group the app
// did not apply. Archived groups carry no members; apply them, never act on absence.
func (c *Client) GroupChanges(ctx context.Context, position, restoreGeneration string, limit int) (GroupPage, error) {
	if limit == 0 {
		limit = 500
	}
	after, afterID, ok := parseGroupPosition(position)
	if !ok || limit < 1 || limit > 500 {
		return GroupPage{}, errors.New("suitedir: groups: bad position or limit")
	}
	q := url.Values{"since": {"0"}, "limit": {strconv.Itoa(limit)}}
	if position != "" {
		q = url.Values{"cursor": {position}, "limit": {strconv.Itoa(limit)}}
		if afterID == "" {
			q = url.Values{"since": {position}, "limit": {strconv.Itoa(limit)}}
		}
	}
	if restoreGeneration != "" {
		q.Set("restore_generation", restoreGeneration)
	}
	var body struct {
		Groups            []GroupChange `json:"groups"`
		Next              string        `json:"next"`
		RestoreGeneration string        `json:"restore_generation"`
	}
	if err := c.fetch(ctx, "groups", q, maxGroupChangesBody, &body); err != nil {
		return GroupPage{}, err
	}
	if body.Groups == nil || len(body.Groups) > limit {
		return GroupPage{}, errors.New("suitedir: groups: response has no groups list")
	}
	for _, g := range body.Groups {
		if !erasedOrg.MatchString(g.OrgID) || g.ID == "" || len(g.ID) > 64 ||
			strings.TrimSpace(g.Name) == "" || !validSlug(g.Slug) ||
			!(g.State == GroupArchived && len(g.Members) == 0 || g.State == GroupActive && validMembers(g.Members)) ||
			g.Revision < after || g.Revision == after && (afterID == "" || g.ID <= afterID) {
			return GroupPage{}, fmt.Errorf("suitedir: groups: malformed entry %q", g.ID)
		}
		after, afterID = g.Revision, g.ID
	}
	page := GroupPage{Groups: body.Groups, Position: position, More: body.Next != "", RestoreGeneration: body.RestoreGeneration}
	if n := len(body.Groups); n > 0 {
		page.Position = strconv.FormatInt(after, 10) + "." + afterID
		if page.More && body.Next != page.Position {
			return GroupPage{}, errors.New("suitedir: groups: next is not the last entry")
		}
	} else if page.More {
		return GroupPage{}, errors.New("suitedir: groups: next on an empty page")
	}
	for i := range page.Groups {
		if page.Groups[i].State == GroupArchived {
			page.Groups[i].Members = []string{}
		}
	}
	return page, nil
}

// parseGroupPosition reads "" (0), "<revision>" or "<revision>.<id>".
func parseGroupPosition(p string) (int64, string, bool) {
	if p == "" {
		return 0, "", true
	}
	rev, id, cut := strings.Cut(p, ".")
	n, err := strconv.ParseInt(rev, 10, 64)
	if err != nil || n < 0 || cut && (id == "" || len(id) > 64) || strconv.FormatInt(n, 10) != rev {
		return 0, "", false
	}
	return n, id, true
}

// resyncError reads a 409 org_resync_required body.
func resyncError(status int, raw []byte) error {
	var e struct {
		Error             string `json:"error"`
		RestoreGeneration string `json:"restore_generation"`
	}
	if status == http.StatusConflict && json.Unmarshal(raw, &e) == nil && e.Error == "org_resync_required" && e.RestoreGeneration != "" {
		return &ResyncError{Generation: e.RestoreGeneration}
	}
	return nil
}
