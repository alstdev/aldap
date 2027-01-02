package upstream

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
)

// ErrNotThere reports that the directory has no entry with the identifier of
// the person now, or has several: the password was sent nowhere.
var ErrNotThere = errors.New("the directory has no entry with the identifier of the account")

// Person is the one entry a password is checked with (SPEC §50.2, rule 5). It
// is known by the identifier the records of the person are kept under: the DN
// it had when it was read last may be somebody else's by now.
type Person struct {
	Scheme identity.Scheme
	// ID is the identifier as Scheme reads it from the entry.
	ID string
	// DN is where the entry was when it was last read. Server is the server
	// that told it in this very sign-in (Result.Server): the entry is not
	// read there again. "" means that DN comes from a copy or from memory.
	DN, Server string
	// Bases are the subtrees the entry may lie in, when it is not at DN.
	Bases []string
	// Others are the subtrees another entry is looked for in (Has), of every
	// application of the directory; nil: Bases.
	Others []string
	// Attrs are the attributes Refuse looks at.
	Attrs []string
	// Refuse looks at the entry as it is now, before the password is sent;
	// its error ends the sign-in. has asks the server that told the entry
	// about another one. nil refuses nothing.
	Refuse func(e Entry, has Has) error
}

// Has reports whether a server that has the entry of the person has the one
// with the identifier id too.
type Has func(id string) (bool, error)

// Is reports whether e is the entry of the person.
func (p *Person) Is(e Entry) bool {
	id, ok := p.Scheme.Read(e.Get(p.Scheme.Attr()))
	return ok && id == p.ID
}

// under reports whether dn lies in one of Bases.
func (p *Person) under(dn string) bool {
	d, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(p.Bases, func(base string) bool {
		b, err := ldapfilter.ParseDN(base)
		return err == nil && d.IsUnder(b)
	})
}

// BindPerson is UserBind for the entry of a person, wherever it lies now. It
// is read on the server the password then goes to: at DN and, when another
// entry or none is there, by the identifier. It returns the entry the
// directory accepted the password for. Nothing is sent when the entry is not
// found (ErrNotThere), when it cannot be read (ErrUnavailable) and when Refuse
// refuses it.
func (u *Upstream) BindPerson(ctx context.Context, p Person, password string) (Entry, error) {
	if password == "" {
		return Entry{}, &BindError{Reason: ReasonAnonymous, Err: ErrEmptyPassword}
	}
	if _, ok := p.Scheme.Read([]string{p.ID}); !ok {
		return Entry{}, ErrNotThere
	}
	var out Entry
	err := u.do(ctx, "bind", func(ctx context.Context, s *server) error {
		e := Entry{DN: p.DN}
		if p.Server == "" || p.Server != s.url.String() {
			var err error
			if e, err = u.personOn(ctx, s, &p); err != nil {
				return err
			}
			if p.Refuse != nil {
				has := func(id string) (bool, error) { return u.hasOn(ctx, s, &p, id) }
				if err := p.Refuse(e, has); err != nil {
					return err
				}
			}
		}
		if err := u.bindOn(ctx, s, e.DN, password); err != nil {
			return err
		}
		out = e
		return nil
	})
	return out, err
}

// ReadPerson reads the entry of a person wherever it lies now; ErrNotThere: the
// directory has none.
func (u *Upstream) ReadPerson(ctx context.Context, p Person) (Entry, error) {
	var out Entry
	err := u.do(ctx, "search", func(ctx context.Context, s *server) error {
		e, err := u.personOn(ctx, s, &p)
		out = e
		return err
	})
	return out, err
}

// Has reports whether the directory has the entry with the identifier id. Only
// a server that has the entry of p can tell: another one may be behind, and
// would have a deleted entry still. ErrNotThere: the server asked does not have
// the entry of p.
func (u *Upstream) Has(ctx context.Context, p Person, id string) (bool, error) {
	there := false
	err := u.do(ctx, "search", func(ctx context.Context, s *server) error {
		_, err := u.personOn(ctx, s, &p)
		if err == nil {
			there, err = u.hasOn(ctx, s, &p, id)
		}
		return err
	})
	return there, err
}

// hasOn is Has on a server that has the entry of p.
func (u *Upstream) hasOn(ctx context.Context, s *server, p *Person, id string) (bool, error) {
	o := Person{Scheme: p.Scheme, ID: id, Bases: p.Bases}
	if p.Others != nil {
		o.Bases = p.Others
	}
	for _, req := range o.lookups() {
		es, err := u.entriesOn(ctx, s, &o, req)
		if err != nil {
			return false, err
		}
		if slices.ContainsFunc(es, o.Is) {
			return true, nil
		}
	}
	return false, nil
}

// personOn reads the entry of a person on one server.
func (u *Upstream) personOn(ctx context.Context, s *server, p *Person) (Entry, error) {
	return p.Find(func(req SearchRequest) ([]Entry, error) { return u.entriesOn(ctx, s, p, req) })
}

// Find is the entry of a person among those read tells: the one at DN or,
// when another one or none is there, the only one with the identifier. The
// model of the rules (SPEC §50.7) calls it with directories of its own.
func (p *Person) Find(read func(SearchRequest) ([]Entry, error)) (Entry, error) {
	if p.DN != "" {
		es, err := read(SearchRequest{Base: p.DN, Scope: ScopeBase, Filter: ldapfilter.True()})
		if err != nil {
			return Entry{}, err
		}
		if len(es) == 1 && p.Is(es[0]) {
			return es[0], nil
		}
	}
	var found []Entry
	for _, req := range p.lookups() {
		es, err := read(req)
		if err != nil {
			return Entry{}, err
		}
		for _, e := range es {
			if !slices.ContainsFunc(found, func(o Entry) bool { return o.DN == e.DN }) {
				found = append(found, e)
			}
		}
	}
	if len(found) != 1 || !p.Is(found[0]) || !p.under(found[0].DN) {
		return Entry{}, ErrNotThere
	}
	return found[0], nil
}

// lookups are the searches by the identifier: in Active Directory the entry is
// read by its GUID (MS-ADTS 3.1.1.3.1.2.4: <GUID=…> names an object as a base
// DN), so no bytes of objectGUID go into a filter; elsewhere by entryUUID in
// every one of Bases.
func (p *Person) lookups() []SearchRequest {
	switch p.Scheme {
	case identity.GUID:
		return []SearchRequest{{Base: "<GUID=" + identity.GUIDString(p.ID) + ">", Scope: ScopeBase, Filter: ldapfilter.True()}}
	case identity.UUID:
		out := make([]SearchRequest, 0, len(p.Bases))
		for _, base := range p.Bases {
			out = append(out, SearchRequest{Base: base, Scope: ScopeSub, Filter: &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: identity.AttrUUID, Value: p.ID}})
		}
		return out
	case identity.None:
	}
	return nil
}

// Requests is how many requests BindPerson makes at most on one server.
func (p *Person) Requests() int {
	if p.Scheme == identity.GUID {
		return 3
	}
	return 2 + len(p.Bases)
}

// entriesOn runs one search for the entry of a person: a base that is not
// there has none. Any other answer but the entries says nothing about the
// person, so it is the directory that is not available.
func (u *Upstream) entriesOn(ctx context.Context, s *server, p *Person, req SearchRequest) ([]Entry, error) {
	filter, err := SerializeFilter(req.Filter)
	if err != nil {
		return nil, err
	}
	req.Attrs, req.SizeLimit = append([]string{p.Scheme.Attr()}, p.Attrs...), 2
	start := u.now()
	r, err := u.searchOn(ctx, s, req, filter)
	switch {
	case err == nil:
		s.times.searched(u.now().Sub(start))
		return r.Entries, nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return nil, nil
	case isConnError(err), errors.Is(err, ErrServiceRefused), errors.Is(err, context.Canceled):
		return nil, err
	}
	return nil, fmt.Errorf("%w: the entry of the account was not read: %w", ErrUnavailable, err)
}
