package vdir

// This file: who a profile includes, described for the console and
// aldapctl profile show (SPEC §32.9), and how one account of the copy is
// included.

import (
	"strings"

	"aldap/internal/ldapfilter"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// How an account is included in a profile (SPEC §32.9).
const (
	// ViaSubtree: the account lies in a subtree of the profile (bases)
	// and the profile asks nothing more of it.
	ViaSubtree = "subtree"
	// ViaSource: the account lies in a source with a filter of its own.
	ViaSource = "source"
	// ViaGroup: the profile requires one directory group.
	ViaGroup = "group"
	// ViaFilter: the filter of the profile decides (several groups or
	// other conditions).
	ViaFilter = "filter"
)

// Selection describes who a profile includes.
type Selection struct {
	// Searches are the searches a sync of the copy sends to the
	// directory: the base and the resulting filter of each.
	Searches []SelectionSearch
	// Sources are the subtrees of the profile, each with the filter of
	// its own (empty = none).
	Sources []SelectionSearch
	// Groups are the directory groups a person must be a member of, each
	// of them; AnyGroups are groups of which one is enough.
	Groups, AnyGroups []string
	// Nested reports that the membership of a group counts the members of
	// its nested groups.
	Nested bool
	// Conditions are the other terms of the filter of the profile, beyond
	// the object class of a person and the access state.
	Conditions []string
	// Exclude is exclude_filter (empty = none).
	Exclude string
	// DisabledExcluded reports that the accounts disabled in the directory
	// are left out.
	DisabledExcluded bool

	sources []*ldapfilter.DN
	// filtered marks the sources with a filter of their own.
	filtered []bool
}

// SelectionSearch is one base with a filter.
type SelectionSearch struct {
	Base   string `json:"base"`
	Filter string `json:"filter,omitempty"`
}

// personClasses are the terms of a profile filter that only say the
// entry is a person: they are not listed as conditions.
var personClasses = map[string]bool{
	"objectcategory=person": true, "objectclass=user": true, "objectclass=person": true,
	"objectclass=organizationalperson": true, "objectclass=inetorgperson": true, "objectclass=posixaccount": true,
}

// Selection describes who the profile includes: the searches are built
// exactly as SyncReplica builds them.
func (d *Directory) Selection() (Selection, error) {
	var s Selection
	reqs, err := d.scoped("", upstream.ScopeSub, nil)
	if err != nil {
		return s, err
	}
	exclude := d.excludeDisabled()
	for _, rq := range reqs {
		f := rq.filter
		if exclude {
			f = d.withoutDisabled(f)
		}
		s.Searches = append(s.Searches, SelectionSearch{Base: rq.base, Filter: f.String()})
	}
	for _, src := range d.rules.Sources() {
		ss := SelectionSearch{Base: src.Base}
		if src.Filter != nil {
			ss.Filter = src.Filter.String()
		}
		s.Sources = append(s.Sources, ss)
		s.sources = append(s.sources, src.DN)
		s.filtered = append(s.filtered, src.Filter != nil)
	}
	if d.rules.Exclude != nil {
		s.Exclude = d.rules.Exclude.String()
	}
	s.DisabledExcluded = exclude && (d.rules.Kind == "ad" || d.rules.Disabled != nil)
	for _, t := range andTerms(d.rules.Filter) {
		d.classify(&s, t)
	}
	return s, nil
}

// classify sorts one term of the filter of the profile.
func (d *Directory) classify(s *Selection, t *ldapfilter.Filter) {
	if g, nested, ok := groupTerm(t); ok {
		s.Groups = append(s.Groups, g)
		s.Nested = s.Nested || nested
		return
	}
	if t.Kind == ldapfilter.Or && len(t.Children) > 0 {
		var grp []string
		nestedAny := false
		for _, c := range t.Children {
			g, nested, ok := groupTerm(c)
			if !ok {
				grp = nil
				break
			}
			grp = append(grp, g)
			nestedAny = nestedAny || nested
		}
		if grp != nil {
			s.AnyGroups = append(s.AnyGroups, grp...)
			s.Nested = s.Nested || nestedAny
			return
		}
	}
	if t.Kind == ldapfilter.Equality && personClasses[strings.ToLower(t.Attr)+"="+strings.ToLower(t.Value)] {
		return
	}
	if d.disabledTerm(t) {
		s.DisabledExcluded = true
		return
	}
	s.Conditions = append(s.Conditions, t.String())
}

// disabledTerm reports the term that leaves out the disabled accounts.
func (d *Directory) disabledTerm(t *ldapfilter.Filter) bool {
	switch {
	case d.rules.Kind == "ad":
		return t.String() == adEnabled.String()
	case d.rules.Disabled != nil:
		return t.Kind == ldapfilter.Not && len(t.Children) == 1 && t.Children[0].String() == d.rules.Disabled.String()
	}
	return false
}

// andTerms flattens the top-level AND of a filter (nil: no terms).
func andTerms(f *ldapfilter.Filter) []*ldapfilter.Filter {
	if f == nil {
		return nil
	}
	if f.Kind != ldapfilter.And {
		return []*ldapfilter.Filter{f}
	}
	var out []*ldapfilter.Filter
	for _, c := range f.Children {
		out = append(out, andTerms(c)...)
	}
	return out
}

// groupTerm reports a term on memberOf: its group DN and whether nested
// groups count.
func groupTerm(t *ldapfilter.Filter) (string, bool, bool) {
	if !strings.EqualFold(t.Attr, profile.AttrMemberOf) {
		return "", false, false
	}
	switch {
	case t.Kind == ldapfilter.Equality:
		return t.Value, false, true
	case t.Kind == ldapfilter.Extensible && t.MatchingRule == ruleInChain && !t.DNAttributes:
		return t.Value, true, true
	}
	return "", false, false
}

// Via returns how the account with the upstream DN dn is included and
// the DN that says it: the subtree, the source or the group (empty for
// the filter of the profile).
func (s *Selection) Via(dn string) (string, string) {
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		p = nil
	}
	in := -1
	for i, b := range s.sources {
		if p != nil && p.IsUnder(b) {
			in = i
			if s.filtered[i] {
				return ViaSource, s.Sources[i].Base
			}
			break
		}
	}
	switch {
	case len(s.Groups) == 1 && len(s.AnyGroups) == 0 && len(s.Conditions) == 0:
		return ViaGroup, s.Groups[0]
	case len(s.Groups) > 0 || len(s.AnyGroups) > 0 || len(s.Conditions) > 0 || in < 0:
		return ViaFilter, ""
	}
	return ViaSubtree, s.Sources[in].Base
}
