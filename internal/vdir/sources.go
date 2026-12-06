package vdir

import (
	"context"
	"fmt"

	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// upReq is one upstream search that stays inside the profile selection:
// it carries the mandatory filter of source src, and its entries go
// through dropFiltered with src.
type upReq struct {
	base   string
	dn     *ldapfilter.DN
	scope  upstream.Scope
	filter *ldapfilter.Filter
	src    int
}

// scoped turns one logical search for users of the profile into upstream
// requests that stay inside the selection (ТЗ 2.4): every source the
// target reaches is searched with its mandatory filter (Rules.Restrict) AND
// f, then AND extra.
//
//   - target "" searches every source, subtree, at its own base.
//   - scope base reads target from each source it lies under.
//   - scope sub searches target where it lies under a source and every
//     source that lies under target.
//
// A target outside every source, or one that does not parse, yields no
// request: nothing of it is selected. A request equal to one already made
// is dropped, and so is (for an explicit target) a subtree request inside
// an earlier one with the same filter. Any error refuses the whole search:
// no request is ever made without the filter of its source.
func (d *Directory) scoped(target string, scope upstream.Scope, f *ldapfilter.Filter, extra ...*ldapfilter.Filter) ([]upReq, error) {
	return d.scopedIn(nil, target, scope, f, extra...)
}

// scopedTarget is scoped for an explicit target, which is placed by the
// directory's spelling of the filtered source bases as well
// (filteredSources): a target under either spelling of a filtered source
// base is read through that source and its filter.
func (d *Directory) scopedTarget(ctx context.Context, target string, scope upstream.Scope, f *ldapfilter.Filter) ([]upReq, error) {
	var fds []filteredDN
	if target != "" {
		var err error
		if fds, err = d.filteredSources(ctx); err != nil {
			return nil, err
		}
	}
	return d.scopedIn(fds, target, scope, f)
}

// scopedIn is scoped with the spellings fds of the filtered source bases
// (nil: the configured ones).
func (d *Directory) scopedIn(fds []filteredDN, target string, scope upstream.Scope, f *ldapfilter.Filter, extra ...*ldapfilter.Filter) ([]upReq, error) {
	var tdn *ldapfilter.DN
	if target != "" {
		p, ok := parseTarget(target)
		if !ok {
			return nil, nil
		}
		tdn = p
		if scope != upstream.ScopeBase && scope != upstream.ScopeSub {
			return nil, fmt.Errorf("scoped search: unsupported scope %d", scope)
		}
	}
	var out []upReq
	keys := map[string]bool{}
	for i, src := range d.rules.Sources() {
		r := upReq{scope: upstream.ScopeSub, src: i}
		sp := spellings(fds, i, src.DN)
		switch {
		case tdn == nil:
			r.base, r.dn = src.Base, src.DN
		case sp.under(tdn):
			r.base, r.dn, r.scope = target, tdn, scope
		case scope == upstream.ScopeSub && sp.contains(tdn):
			r.base, r.dn = src.Base, src.DN
		default:
			continue
		}
		ff, err := d.rules.Restrict(i, f)
		if err != nil {
			return nil, err
		}
		for _, x := range extra {
			ff = ldapfilter.Inject(ff, x)
		}
		r.filter = ff
		fs := ff.String()
		key := fmt.Sprintf("%d\x00%s\x00%s", r.scope, r.dn.Canonical(), fs)
		if keys[key] {
			continue
		}
		if tdn != nil && covered(out, r, fs) {
			continue
		}
		keys[key] = true
		out = append(out, r)
	}
	return out, nil
}

// spellings returns the spellings of the base of source i: those in fds
// for a filtered source read from the directory, else the configured one.
func spellings(fds []filteredDN, i int, dn *ldapfilter.DN) filteredDN {
	for _, fd := range fds {
		if fd.src == i {
			return fd
		}
	}
	return filteredDN{src: i, dns: []*ldapfilter.DN{dn}}
}

// covered reports whether an earlier subtree request with the same filter
// already contains r.
func covered(done []upReq, r upReq, fs string) bool {
	for _, p := range done {
		if p.scope == upstream.ScopeSub && r.dn.IsUnder(p.dn) && p.filter.String() == fs {
			return true
		}
	}
	return false
}

// parseTarget parses an explicit target; one that does not parse names
// nothing in any source.
func parseTarget(target string) (*ldapfilter.DN, bool) {
	dn, err := ldapfilter.ParseDN(target)
	return dn, err == nil
}
