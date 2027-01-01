package appstore

// This file: the [profile.<name>] table of an application of the console,
// and the directory group in the filter of a profile.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"aldap/internal/ldapfilter"
)

// Env is what the table of an application takes from the configuration.
type Env struct {
	// Mode is server.mode.
	Mode string
	// Upstream is the name of the upstream; empty in standalone.
	Upstream string
	// Kind is the kind of the upstream: ad or generic.
	Kind string
	// PersonFilter is the filter of a person of the mode: the default
	// filter of kind = ad or of the own directory; empty for generic.
	PersonFilter string
}

// matchingRuleInChain counts the members of nested groups (AD).
const matchingRuleInChain = "1.2.840.113556.1.4.1941"

// attrMemberOf is the attribute of a group term.
const attrMemberOf = "memberOf"

// Table renders the [profile.<name>] table of a. The technical password is
// never in it: the core adds its hash from the store.
func Table(a App, env Env) (string, error) {
	filter, err := a.filter(env)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[profile.%s]\n", a.Name)
	kv(&b, "title", quote(a.Title))
	kv(&b, "listen", list([]string{a.Listen}))
	if env.Mode != "standalone" {
		kv(&b, "upstream", quote(env.Upstream))
	}
	kv(&b, "virtual_base", quote("ou="+a.Name+",dc=aldap"))
	kv(&b, "bases", list([]string{a.Base}))
	if filter != "" {
		kv(&b, "filter", quote(filter))
	}
	if env.Mode != "proxy" {
		kv(&b, "auth", quote("local"))
	}
	if env.Mode != "proxy" || a.SecondFactor {
		// In proxy mode the 2FA code needs a copy of the directory (SPEC
		// §35.1); without the code the application asks the directory.
		kv(&b, "cache.mode", quote("replica"))
	}
	if a.SecondFactor {
		kv(&b, "second_factor", quote("totp"))
	}
	kv(&b, "attrs.allow", list(a.Attrs))
	if a.DataLocation != "" {
		kv(&b, "data_location", quote(a.DataLocation))
	}
	if a.TransferBasis != "" {
		kv(&b, "transfer_basis", quote(a.TransferBasis))
	}
	kv(&b, "client_bind.dn", quote(a.BindDN))
	kv(&b, "user_bind.require_membership", "true")
	return b.String(), nil
}

// Export renders the table of a for the configuration file, with a note
// on the technical password the service keeps.
func Export(a App, env Env) (string, error) {
	t, err := Table(a, env)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("# Created in the admin panel %s by %s; last changed %s by %s.\n"+
		"# The technical password is kept by the service as a hash. Before this table\n"+
		"# moves into the configuration file, delete the application in the admin panel\n"+
		"# and set client_bind.password_file with a new password.\n%s",
		a.Created.UTC().Format(time.RFC3339), oneLine(a.CreatedBy), a.Changed.UTC().Format(time.RFC3339), oneLine(a.ChangedBy), t), nil
}

// filter is the filter of the application: the person filter of the
// mode, the group and the filter of the console, AND-ed.
func (a App) filter(env Env) (string, error) {
	var terms []*ldapfilter.Filter
	for _, s := range []string{env.PersonFilter, a.Filter} {
		if s == "" {
			continue
		}
		f, err := ldapfilter.Parse(s)
		if err != nil {
			return "", fmt.Errorf("%w: filter: %v", ErrInvalid, err) //nolint:errorlint // one sentinel, the cause as text
		}
		if f.Kind == ldapfilter.And {
			terms = append(terms, f.Children...)
			continue
		}
		terms = append(terms, f)
	}
	if a.Group != "" {
		terms = append(terms, &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: attrMemberOf, Value: a.Group})
	}
	switch len(terms) {
	case 0:
		return "", nil
	case 1:
		return terms[0].String(), nil
	}
	return (&ldapfilter.Filter{Kind: ldapfilter.And, Children: terms}).String(), nil
}

// GroupOf returns the one directory group of a filter: the term on
// memberOf among the terms AND-ed at its top. ok is false when the
// filter has several, or a group inside OR or NOT, or does not parse:
// then the file decides and the console does not change the group.
func GroupOf(filter string) (group string, ok bool) {
	if filter == "" {
		return "", true
	}
	f, err := ldapfilter.Parse(filter)
	if err != nil {
		return "", false
	}
	var found []*ldapfilter.Filter
	if !collect(f, &found) || len(found) > 1 {
		return "", false
	}
	if len(found) == 0 {
		return "", true
	}
	return found[0].Value, true
}

// WithGroup returns the filter with its one group replaced by group, or
// with the group added when it has none. The kind of the term stays: a
// term counting nested groups keeps counting them.
func WithGroup(filter, group string) (string, error) {
	if _, ok := GroupOf(filter); !ok {
		return "", fmt.Errorf("%w: the filter of the file names several groups or a group inside OR or NOT; the admin panel does not change it", ErrInvalid)
	}
	term := &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: attrMemberOf, Value: group}
	if filter == "" {
		return term.String(), nil
	}
	f, err := ldapfilter.Parse(filter)
	if err != nil {
		return "", fmt.Errorf("%w: filter: %v", ErrInvalid, err) //nolint:errorlint // one sentinel, the cause as text
	}
	var found []*ldapfilter.Filter
	collect(f, &found)
	switch {
	case len(found) == 1:
		found[0].Value = group
	case f.Kind == ldapfilter.And:
		f.Children = append(f.Children, term)
	default:
		f = &ldapfilter.Filter{Kind: ldapfilter.And, Children: []*ldapfilter.Filter{f, term}}
	}
	return f.String(), nil
}

// collect gathers the group terms AND-ed at the top of f; it returns
// false when a group term lies anywhere else.
func collect(f *ldapfilter.Filter, out *[]*ldapfilter.Filter) bool {
	switch {
	case f.Kind == ldapfilter.And:
		for _, c := range f.Children {
			if !collect(c, out) {
				return false
			}
		}
		return true
	case isGroupTerm(f):
		*out = append(*out, f)
		return true
	}
	return !mentionsGroup(f)
}

func isGroupTerm(f *ldapfilter.Filter) bool {
	if !strings.EqualFold(f.Attr, attrMemberOf) {
		return false
	}
	return f.Kind == ldapfilter.Equality || (f.Kind == ldapfilter.Extensible && f.MatchingRule == matchingRuleInChain && !f.DNAttributes)
}

func mentionsGroup(f *ldapfilter.Filter) bool {
	if strings.EqualFold(f.Attr, attrMemberOf) {
		return true
	}
	for _, c := range f.Children {
		if mentionsGroup(c) {
			return true
		}
	}
	return false
}

func kv(b *strings.Builder, key, value string) {
	b.WriteString(key)
	b.WriteString(" = ")
	b.WriteString(value)
	b.WriteByte('\n')
}

func list(vs []string) string {
	q := make([]string, len(vs))
	for i, v := range vs {
		q[i] = quote(v)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// quote writes a TOML basic string: quotes, backslashes and control
// characters escaped.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			b.WriteString(`\u` + fmt.Sprintf("%04X", r))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// oneLine keeps a name for a comment on one line.
func oneLine(s string) string {
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}
