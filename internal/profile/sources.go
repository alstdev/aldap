package profile

import (
	"errors"
	"fmt"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
)

// ErrNoSource reports a request for a source the profile does not have;
// callers refuse the operation instead of searching without its filter.
var ErrNoSource = errors.New("profile: no such source")

// Source is one subtree of the profile selection: a bases entry (Filter nil)
// or a sources entry. The users of the profile are, over all sources, the
// entries under Base that match Restrict(i, nil).
type Source struct {
	// Base is the upstream DN as configured (sent to the upstream as is).
	Base string
	// DN is Base parsed.
	DN *ldapfilter.DN
	// Filter is the filter of this source alone (nil = none).
	Filter *ldapfilter.Filter
}

// compileSources parses bases and sources. A DN or filter that does not
// parse fails the profile: a source must never run without its filter.
func (r *Rules) compileSources(name string, p *config.Profile, u *config.Upstream) error {
	for i, b := range p.Bases {
		dn, err := ldapfilter.ParseDN(b)
		if err != nil {
			return fmt.Errorf("profile %s: bases[%d]: %w", name, i, err)
		}
		r.sources = append(r.sources, Source{Base: b, DN: dn})
	}
	lim := ldapfilter.Limits{MaxDepth: p.Limits.MaxFilterDepth, MaxLen: p.Limits.MaxFilterLen}
	for i, sc := range p.Sources {
		dn, err := ldapfilter.ParseDN(sc.Base)
		if err != nil {
			return fmt.Errorf("profile %s: sources[%d].base: %w", name, i, err)
		}
		if len(dn.RDNs) == 0 {
			return fmt.Errorf("profile %s: sources[%d].base: empty DN", name, i)
		}
		src := Source{Base: sc.Base, DN: dn}
		if sc.Filter != "" {
			if src.Filter, err = ldapfilter.ParseWithLimits(sc.Filter, lim); err != nil {
				return fmt.Errorf("profile %s: sources[%d].filter: %w", name, i, err)
			}
		}
		r.sources = append(r.sources, src)
	}
	// Overlapping subtrees are allowed only when neither has a filter
	// (the validator refuses the rest; this keeps a profile compiled
	// without validation from selecting nested users through the wider
	// source in spite of the narrower one's filter).
	for i := range r.sources {
		for j := i + 1; j < len(r.sources); j++ {
			a, b := r.sources[i], r.sources[j]
			if (a.Filter != nil || b.Filter != nil) && (a.DN.IsUnder(b.DN) || b.DN.IsUnder(a.DN)) {
				return fmt.Errorf("profile %s: sources %q and %q overlap and one has a filter", name, a.Base, b.Base)
			}
		}
	}
	if r.hasFilteredSource() {
		for _, s := range r.sources {
			if s.DN.HasHex() {
				return fmt.Errorf("profile %s: %q has a #hex value beside a filtered source", name, s.Base)
			}
		}
	}
	return r.compileAccountBases(name, u)
}

// hasFilteredSource reports whether a source of the profile has a filter.
func (r *Rules) hasFilteredSource() bool {
	for _, s := range r.sources {
		if s.Filter != nil {
			return true
		}
	}
	return false
}

// Sources returns the sources of the selection (bases first). The slice
// and its filters must not be modified.
func (r *Rules) Sources() []Source { return r.sources }

// Bases returns the base DNs of all sources, in order.
func (r *Rules) Bases() []string {
	out := make([]string, len(r.sources))
	for i, s := range r.sources {
		out[i] = s.Base
	}
	return out
}

// Restrict returns f (nil = absolute true) AND the mandatory filter of
// source i: the profile filter, the filter of the source and NOT
// exclude_filter, combined on the AST. It is the one place where they are
// combined; every upstream search for users of the profile goes through
// it. For a source without a filter the result is exactly f AND filter
// AND NOT exclude_filter, as before sources existed.
func (r *Rules) Restrict(i int, f *ldapfilter.Filter) (*ldapfilter.Filter, error) {
	if i < 0 || i >= len(r.sources) {
		return nil, fmt.Errorf("%w: %d of %d", ErrNoSource, i, len(r.sources))
	}
	return r.mandatory(f, r.sources[i].Filter), nil
}

// Outside returns f AND the profile filter AND NOT exclude_filter: the
// mandatory filter of a group base (members.bases) that lies outside every
// filtered source, where groups select as they did before sources existed.
// A subtree under a filtered source is never searched with it: use
// Restrict with that source.
func (r *Rules) Outside(f *ldapfilter.Filter) *ldapfilter.Filter {
	return r.mandatory(f, nil)
}

func (r *Rules) mandatory(f, source *ldapfilter.Filter) *ldapfilter.Filter {
	if f == nil {
		f = ldapfilter.True()
	}
	out := ldapfilter.Inject(f, r.Filter)
	out = ldapfilter.Inject(out, source)
	return ldapfilter.Exclude(out, r.Exclude)
}
