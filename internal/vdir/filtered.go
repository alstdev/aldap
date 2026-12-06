package vdir

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// filteredDN is a filtered source of the profile with each spelling of its
// base: the configured one and, when it differs, the directory's own.
type filteredDN struct {
	src int
	dns []*ldapfilter.DN
}

// filteredTTL is how long the directory's spelling of the filtered source
// bases is kept before it is read again; filteredRetry is the wait before
// the next read after a failed one.
const (
	filteredTTL   = 5 * time.Minute
	filteredRetry = 30 * time.Second
)

// errFilteredBase reports a definitive answer to the base read of a
// filtered source that leaves its entries unplaceable: no such object, no
// entry, or a DN ALDAP cannot parse.
var errFilteredBase = errors.New("filtered source base")

// presentObjectClass matches every entry: a base read of a container.
var presentObjectClass = &ldapfilter.Filter{Kind: ldapfilter.Present, Attr: "objectClass"}

// filteredSources returns the filtered sources of the profile (none: nil,
// without any request) with the DN the directory gives each base. A
// directory can take a configured base for a subtree whose entries it
// returns under another spelling (characters it ignores, a normalization
// or a folding ALDAP does not make), so where an entry lies is decided by
// the spelling of the directory itself as well as by the configured one.
// The base is read with no attribute and the read is repeated after
// filteredTTL. A definitive answer that leaves the entries unplaceable
// (errFilteredBase: noSuchObject, which a directory also gives for a base
// its ACL hides while the entries below it stay visible from a parent) is
// an error whatever was read before; any other failed read keeps a
// previous read and is retried after filteredRetry, and without one it is
// an error. An error refuses the search: no entry is placed without the
// directory's spelling.
func (d *Directory) filteredSources(ctx context.Context) ([]filteredDN, error) {
	var idx []int
	for i, src := range d.rules.Sources() {
		if src.Filter != nil {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil, nil
	}
	now := d.now()
	d.fdMu.Lock()
	cached, exp, ferr := d.fd, d.fdExp, d.fdErr
	d.fdMu.Unlock()
	if now.Before(exp) {
		if ferr != nil {
			return nil, ferr
		}
		if cached != nil {
			return cached, nil
		}
	}
	out, err := d.readFiltered(ctx, idx)
	d.fdMu.Lock()
	defer d.fdMu.Unlock()
	switch {
	case err == nil:
		d.fd, d.fdErr, d.fdExp = out, nil, now.Add(filteredTTL)
		return out, nil
	case errors.Is(err, errFilteredBase):
		d.log.Error("filtered source base cannot be placed, searches are refused", "err", err)
		d.fd, d.fdErr, d.fdExp = nil, err, now.Add(filteredRetry)
		return nil, err
	case cached != nil:
		d.log.Warn("filtered source base read failed, the previous read is kept", "err", err)
		d.fdExp = now.Add(filteredRetry)
		return cached, nil
	default:
		return nil, err
	}
}

// readFiltered reads the bases of the filtered sources idx. The mock and
// a profile without an upstream place entries by the configured DN alone
// (the mock compares DNs as ALDAP does).
func (d *Directory) readFiltered(ctx context.Context, idx []int) ([]filteredDN, error) {
	srcs := d.rules.Sources()
	out := make([]filteredDN, 0, len(idx))
	for _, i := range idx {
		fd := filteredDN{src: i, dns: []*ldapfilter.DN{srcs[i].DN}}
		if d.src == nil || d.rules.Mode == "mock" {
			out = append(out, fd)
			continue
		}
		r, err := d.src.Search(ctx, upstream.SearchRequest{Base: srcs[i].Base, Scope: upstream.ScopeBase, Filter: presentObjectClass,
			Attrs: []string{"1.1"}, SizeLimit: 1})
		switch {
		case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
			return nil, fmt.Errorf("%w %q: no such object", errFilteredBase, srcs[i].Base)
		case err != nil:
			return nil, fmt.Errorf("filtered source %q: %w", srcs[i].Base, err)
		case len(r.Entries) != 1:
			return nil, fmt.Errorf("%w %q: base read returned %d entries", errFilteredBase, srcs[i].Base, len(r.Entries))
		default:
			dn, err := ldapfilter.ParseDN(r.Entries[0].DN)
			if err != nil {
				return nil, fmt.Errorf("%w %q: directory DN: %w", errFilteredBase, srcs[i].Base, err)
			}
			if !dn.Equal(srcs[i].DN) {
				d.log.Warn("filtered source base is spelled differently by the directory", "base", srcs[i].Base, "directory_dn", r.Entries[0].DN)
				fd.dns = append(fd.dns, dn)
			}
		}
		out = append(out, fd)
	}
	return out, nil
}

// dropFiltered removes from the entries of a request made with the filter
// of source own (-1: of no source) every entry under another filtered
// source, by either spelling of its base: such an entry was not selected
// through that source's filter. An entry whose DN does not parse cannot be
// placed and is removed too (a user missing rather than unfiltered).
// Without filtered sources the entries are returned as they are.
func (d *Directory) dropFiltered(ctx context.Context, own int, es []upstream.Entry) ([]upstream.Entry, error) {
	if len(es) == 0 {
		return es, nil
	}
	fds, err := d.filteredSources(ctx)
	if err != nil || len(fds) == 0 {
		return es, err
	}
	out := make([]upstream.Entry, 0, len(es))
	for _, e := range es {
		edn, err := ldapfilter.ParseDN(e.DN)
		if err != nil || underFiltered(fds, own, edn) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// underFiltered reports whether dn lies under a filtered source other than
// own.
func underFiltered(fds []filteredDN, own int, dn *ldapfilter.DN) bool {
	for _, fd := range fds {
		if fd.src != own && fd.under(dn) {
			return true
		}
	}
	return false
}

// under reports whether dn lies under either spelling of the source base.
func (fd filteredDN) under(dn *ldapfilter.DN) bool {
	for _, b := range fd.dns {
		if dn.IsUnder(b) {
			return true
		}
	}
	return false
}

// contains reports whether either spelling of the source base lies under
// dn.
func (fd filteredDN) contains(dn *ldapfilter.DN) bool {
	for _, b := range fd.dns {
		if b.IsUnder(dn) {
			return true
		}
	}
	return false
}
