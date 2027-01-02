package vdir

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// OwnEntry is an entry of the own directory of server.mode = standalone as
// its profiles read it (SPEC §25.7): a user, a group or an organizational
// unit with its attributes.
type OwnEntry struct {
	DN    string
	Attrs map[string][]string
	// NoAccess marks an account that cannot sign in now: disabled or past
	// its end.
	NoAccess bool
}

// ErrOwnBind reports a directory bind sent to the own directory: it has
// no directory passwords, only own ones (auth = "local").
var ErrOwnBind = errors.New("the own directory has no directory passwords")

// Own answers the searches of the profiles of the own directory from a
// snapshot in memory. The profiles read it as a directory copy
// (cache.mode = replica), so search and bind with an own password take
// the path of server.mode = vault (SPEC §25.7). An account without access
// is returned only to a request that names its access state
// (dirstate.AttrOwnDisabled): the sync of the copy, which refuses its
// binds with the reason. Every other request does not see it, the
// membership of the virtual groups among them (SPEC §25.3). Own is safe
// for concurrent use.
type Own struct {
	snap atomic.Pointer[ownSnap]
	// mu serializes searches: evaluating a filter memoizes the canonical
	// DNs of an entry (entry.canonValues), and the profiles share entries.
	mu sync.Mutex
}

type ownEntry struct {
	mockEntry
	noAccess bool
}

// ownSnap is one snapshot of the own directory. byDN holds the positions of
// the entries by canonical DN, in snapshot order: equal DNs have equal
// canonical forms, so a base search looks at these entries only instead of
// the whole snapshot (a group of a profile is resolved with base searches,
// two for each member).
type ownSnap struct {
	entries []ownEntry
	byDN    map[string][]int
}

// NewOwn returns an own directory without entries; Set fills it.
func NewOwn() *Own {
	o := &Own{}
	o.snap.Store(&ownSnap{byDN: map[string][]int{}})
	return o
}

// Set replaces the snapshot. Entries whose DN does not parse are left out.
func (o *Own) Set(entries []OwnEntry) {
	out := &ownSnap{entries: make([]ownEntry, 0, len(entries)), byDN: make(map[string][]int, len(entries))}
	for _, oe := range entries {
		dn, err := ldapfilter.ParseDN(oe.DN)
		if err != nil {
			continue
		}
		e := &entry{dn: oe.DN}
		for name, vals := range oe.Attrs {
			if len(vals) > 0 {
				e.add(name, vals...)
			}
		}
		key := dn.Canonical()
		out.byDN[key] = append(out.byDN[key], len(out.entries))
		out.entries = append(out.entries, ownEntry{mockEntry: mockEntry{e: e, dn: dn}, noAccess: oe.NoAccess})
	}
	o.snap.Store(out)
}

// Len returns the number of entries of the snapshot.
func (o *Own) Len() int { return len(o.snap.Load().entries) }

// Name implements Searcher.
func (o *Own) Name() string { return "directory" }

// Search implements Searcher over the snapshot.
func (o *Own) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	base, err := ldapfilter.ParseDN(req.Base)
	if err != nil {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, err)
	}
	f := req.Filter
	if f == nil {
		f = ldapfilter.True()
	}
	state := false
	for _, a := range req.Attrs {
		if strings.EqualFold(a, dirstate.AttrOwnDisabled) {
			state = true
		}
	}
	res := &upstream.Result{Pages: 1, Server: "directory"}
	o.mu.Lock()
	defer o.mu.Unlock()
	snap := o.snap.Load()
	// keep adds one entry in scope and reports whether the search goes on.
	keep := func(oe *ownEntry) bool {
		if oe.noAccess && !state {
			return true
		}
		var in bool
		switch req.Scope {
		case upstream.ScopeBase:
			in = oe.dn.Equal(base)
		case upstream.ScopeOne:
			in = oe.dn.Parent() != nil && oe.dn.Parent().Equal(base)
		default:
			in = oe.dn.IsUnder(base)
		}
		if !in || oe.e.evaluate(f) != triTrue {
			return true
		}
		if req.SizeLimit > 0 && len(res.Entries) >= req.SizeLimit {
			res.Truncated = true
			return false
		}
		res.Entries = append(res.Entries, mockProject(oe.e, req.Attrs))
		return true
	}
	if req.Scope == upstream.ScopeBase {
		for _, i := range snap.byDN[base.Canonical()] {
			if !keep(&snap.entries[i]) {
				break
			}
		}
		return res, nil
	}
	for i := range snap.entries {
		if !keep(&snap.entries[i]) {
			break
		}
	}
	return res, nil
}

// UserBind implements Searcher: the own directory checks own passwords
// only (auth = "local"), never through a directory bind.
func (o *Own) UserBind(context.Context, string, string) error { return ErrOwnBind }

// BindPerson implements Searcher, like UserBind.
func (o *Own) BindPerson(context.Context, upstream.Person, string) (upstream.Entry, error) {
	return upstream.Entry{}, ErrOwnBind
}
