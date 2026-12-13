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
	snap atomic.Pointer[[]ownEntry]
	// mu serializes searches: evaluating a filter memoizes the canonical
	// DNs of an entry (entry.canonValues), and the profiles share entries.
	mu sync.Mutex
}

type ownEntry struct {
	mockEntry
	noAccess bool
}

// NewOwn returns an own directory without entries; Set fills it.
func NewOwn() *Own {
	o := &Own{}
	o.snap.Store(&[]ownEntry{})
	return o
}

// Set replaces the snapshot. Entries whose DN does not parse are left out.
func (o *Own) Set(entries []OwnEntry) {
	out := make([]ownEntry, 0, len(entries))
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
		out = append(out, ownEntry{mockEntry: mockEntry{e: e, dn: dn}, noAccess: oe.NoAccess})
	}
	o.snap.Store(&out)
}

// Len returns the number of entries of the snapshot.
func (o *Own) Len() int { return len(*o.snap.Load()) }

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
	for _, oe := range *o.snap.Load() {
		if oe.noAccess && !state {
			continue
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
			continue
		}
		if req.SizeLimit > 0 && len(res.Entries) >= req.SizeLimit {
			res.Truncated = true
			break
		}
		res.Entries = append(res.Entries, mockProject(oe.e, req.Attrs))
	}
	return res, nil
}

// UserBind implements Searcher: the own directory checks own passwords
// only (auth = "local"), never through a directory bind.
func (o *Own) UserBind(context.Context, string, string) error { return ErrOwnBind }
