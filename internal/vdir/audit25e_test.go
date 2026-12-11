package vdir

// Stage 25e audit: regression tests of the findings in the sync of the
// directory copy and its guard (docs/AUDIT.md, «Stage 25e»).

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/upstream"
)

// cutAt returns what upstream.searchOn returns when the size limit of the
// directory cuts a search sent without a client size limit: the first
// keep entries, Result.Truncated and no error.
func cutAt(r *upstream.Result, err error, req upstream.SearchRequest, keep int) (*upstream.Result, error) {
	if err != nil || r == nil || req.SizeLimit != 0 || len(r.Entries) <= keep {
		return r, err
	}
	out := *r
	out.Entries = append([]upstream.Entry(nil), r.Entries[:keep]...)
	out.Truncated = true
	return &out, nil
}

// cutSearcher is an upstream whose size limit is keep entries.
type cutSearcher struct {
	Searcher
	keep int
}

func (s cutSearcher) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	r, err := s.Searcher.Search(ctx, req)
	return cutAt(r, err, req, s.keep)
}

// cutSource is the same for the searches of the group membership.
type cutSource struct {
	SearchSource
	keep int
}

func (s cutSource) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	r, err := s.SearchSource.Search(ctx, req)
	return cutAt(r, err, req, s.keep)
}

// TestAudit25e_ReplicaSync_TruncatedUsers: a sync whose user search the
// directory cut at its size limit fails, so the copy in force stays and
// replica_sync_failed reports it (finding E-17). Before the fix the cut
// result became the copy: in vault mode every account past the cut was an
// unknown account for own and directory passwords alike, and the cut copy
// was written to replica.db.
func TestAudit25e_ReplicaSync_TruncatedUsers(t *testing.T) {
	f := accessFixture(t, false)
	before := ReplicaAccounts(f.d.o.Replica.(staticReplica).data)
	if len(before) < 5 {
		t.Fatalf("fixture copy has %d accounts", len(before))
	}
	f.d.up = cutSearcher{Searcher: f.d.up, keep: 3}
	data, n, err := f.d.SyncReplica(context.Background())
	if errors.Is(err, errTruncated) {
		// A replica without the access state (server.mode = proxy) keeps
		// its behavior: the proxy mode does not change (CLAUDE.md, rule
		// 8; OPEN in docs/DECISIONS.md, «Cut replica sync in the proxy
		// mode»).
		p := newFixture(t, nil)
		p.d.up = cutSearcher{Searcher: p.d.up, keep: 3}
		if _, _, err := p.d.SyncReplica(context.Background()); err != nil {
			t.Fatalf("without the access state a cut sync gave err=%v; the proxy mode must not change", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	// The effect of the cut copy on a valid account past the cut (test
	// directory passwords are "<sAMAccountName>-pass").
	inCut := map[string]bool{}
	for _, a := range ReplicaAccounts(data) {
		inCut[strings.ToLower(a.DN)] = true
	}
	who, reason := "", ""
	for _, a := range before {
		if !inCut[strings.ToLower(a.DN)] && a.Refusal(time.Now(), false) == "" && a.SAM != "" {
			f.d.up = f.d.up.(cutSearcher).Searcher
			f.d.o.Replica = staticReplica{data: data}
			who = a.SAM
			_, reason, _ = f.bindAs(t, a.SAM, a.SAM+"-pass")
			break
		}
	}
	t.Fatalf("a sync cut at the size limit of the directory became the copy: %d of %d accounts; bind of the valid account %s past the cut: reason %q",
		n, len(before), who, reason)
}

// TestAudit25e_ReplicaSync_TruncatedMembership: the group membership the
// sync reads is complete too (finding E-17): a member search cut at the
// size limit fails the sync instead of leaving the members past the cut
// out of the groups of the copy.
func TestAudit25e_ReplicaSync_TruncatedMembership(t *testing.T) {
	f := accessFixture(t, false, func(p *config.Profile) {
		p.Groups = map[string]config.Group{"staff": {ObjectClass: "groupOfNames", Members: config.GroupMembers{ADGroups: []string{staffGroup}}}}
	})
	full := len(f.d.o.Replica.(staticReplica).data.(*replicaData).mem.byName["staff"].members)
	if full < 5 {
		t.Fatalf("fixture group has %d members", full)
	}
	f.d.src = cutSource{SearchSource: f.d.src, keep: 3}
	data, _, err := f.d.SyncReplica(context.Background())
	if errors.Is(err, errTruncated) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("a member search cut at the size limit of the directory became the copy: the group has %d of %d members",
		len(data.(*replicaData).mem.byName["staff"].members), full)
}

// TestAudit25e_Guard_CountsExpiredAccounts: the sync guard counts an
// account that the new snapshot makes expired like one it disables
// (finding E-18): the sign-in refuses both the same way (SPEC §17.2).
// Before the fix a directory that set accountExpires in the past on every
// account locked everyone out of the own passwords without sync_held.
func TestAudit25e_Guard_CountsExpiredAccounts(t *testing.T) {
	f := accessFixture(t, false)
	cur := f.d.o.Replica.(staticReplica).data
	now := time.Now()
	past := strconv.FormatInt(dirstate.ToFileTime(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)), 10)
	expired := 0
	for _, a := range ReplicaAccounts(cur) {
		if a.Refusal(now, false) != "" {
			continue
		}
		f.setAttr(t, a.DN, "accountExpires", past)
		expired++
	}
	next, _, err := f.d.SyncReplica(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	d := GuardDiff(cur, next, now, false)
	if g := (dirstate.Guard{Percent: 20, MinUsers: 1}); !g.Holds(d) || d.Lost != expired {
		t.Fatalf("the guard applies a snapshot that expires %d of %d accounts: lost=%d percent=%v", expired, d.Before, d.Lost, d.Percent)
	}
	for _, c := range d.Changes {
		if c.Change != dirstate.ChangeExpired {
			t.Errorf("change %+v, want %q", c, dirstate.ChangeExpired)
		}
	}
}
