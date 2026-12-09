package vdir

import (
	"strconv"
	"strings"
	"sync"
	"unicode"

	"aldap/internal/ldapfilter"
)

// Matching rule OIDs evaluated locally (AD bit matches).
const (
	ruleBitAnd = "1.2.840.113556.1.4.803"
	ruleBitOr  = "1.2.840.113556.1.4.804"
)

// dnAttrs are attributes with DN syntax: equality on them is DN equality.
var dnAttrs = map[string]bool{"member": true, "memberof": true, "distinguishedname": true, "manager": true}

// matches evaluates a filter against an in-memory entry (post-filtering of
// computed and virtual attributes, container and group entries, honeytoken
// and mock entries): case-insensitive equality, substring, presence,
// ordering (numeric when both sides are integers), approx as equality, DN
// equality for DN-syntax attributes, AD bit matching rules; any other
// extensible match does not match.
func (e *entry) matches(f *ldapfilter.Filter) bool {
	if f == nil {
		return true
	}
	switch f.Kind {
	case ldapfilter.And:
		for _, c := range f.Children {
			if !e.matches(c) {
				return false
			}
		}
		return true
	case ldapfilter.Or:
		for _, c := range f.Children {
			if e.matches(c) {
				return true
			}
		}
		return false
	case ldapfilter.Not:
		return len(f.Children) == 1 && !e.matches(f.Children[0])
	case ldapfilter.Present:
		// Every entry has an object class (AD answers (objectClass=*) for all).
		return strings.EqualFold(f.Attr, "objectClass") || len(e.get(f.Attr)) > 0
	case ldapfilter.Equality, ldapfilter.Approx:
		return e.equal(f.Attr, f.Value)
	case ldapfilter.Substring:
		for _, v := range e.get(f.Attr) {
			if substringMatch(strings.ToLower(v), f) {
				return true
			}
		}
		return false
	case ldapfilter.GreaterOrEqual:
		return e.ordering(f, func(c int) bool { return c >= 0 })
	case ldapfilter.LessOrEqual:
		return e.ordering(f, func(c int) bool { return c <= 0 })
	case ldapfilter.Extensible:
		return e.extensible(f)
	}
	return false
}

func (e *entry) equal(attr, value string) bool {
	if strings.EqualFold(attr, "objectCategory") && !strings.Contains(value, "=") {
		// AD resolves a bare class name (objectCategory=person) to the schema DN.
		for _, v := range e.get(attr) {
			if strings.EqualFold(v, value) {
				return true
			}
			if dn, err := ldapfilter.ParseDN(v); err == nil && len(dn.RDNs) > 0 && len(dn.RDNs[0].AVAs) == 1 && strings.EqualFold(dn.RDNs[0].AVAs[0].Value, value) {
				return true
			}
		}
		return false
	}
	if dnAttrs[strings.ToLower(attr)] {
		if w, ok := canonicalFilterDN(value); ok {
			for _, got := range e.canonValues(attr) {
				if got == w {
					return true
				}
			}
			return false
		}
	}
	for _, v := range e.get(attr) {
		if strings.EqualFold(v, value) {
			return true
		}
	}
	return false
}

// tri is the three-valued result of a filter (RFC 4511 §4.5.1.7).
type tri int8

const (
	triFalse tri = iota
	triTrue
	triUndefined
)

// evaluate is matches with the three-valued logic of RFC 4511: an
// extensible match with a matching rule the matcher does not implement is
// Undefined, and NOT Undefined stays Undefined, so a term that would rule
// an entry out through such a rule never lets it in. The mock upstream
// answers with it: its filter carries the mandatory filter of the profile
// (exclude_filter as a NOT).
func (e *entry) evaluate(f *ldapfilter.Filter) tri {
	if f == nil {
		return triTrue
	}
	switch f.Kind {
	case ldapfilter.And:
		out := triTrue
		for _, c := range f.Children {
			r := e.evaluate(c)
			if r == triFalse {
				return triFalse
			}
			if r == triUndefined {
				out = triUndefined
			}
		}
		return out
	case ldapfilter.Or:
		out := triFalse
		for _, c := range f.Children {
			r := e.evaluate(c)
			if r == triTrue {
				return triTrue
			}
			if r == triUndefined {
				out = triUndefined
			}
		}
		return out
	case ldapfilter.Not:
		if len(f.Children) != 1 {
			return triUndefined
		}
		r := e.evaluate(f.Children[0])
		if r == triUndefined {
			return triUndefined
		}
		if r == triTrue {
			return triFalse
		}
		return triTrue
	default:
		return e.evaluateLeaf(f)
	}
}

// evaluateLeaf evaluates a filter leaf as a directory would: an attribute
// named by an OID or another name of an attribute the matcher knows is that
// attribute (the values held under all its names); an attribute named by
// an OID it does not know, an extensible match without an attribute or
// with a matching rule it does not implement, a dnAttributes match with a
// matching rule, and a DN assertion that does not parse are Undefined;
// (attr:=value) is equality; values compare with insignificant spaces (RFC
// 4518 section 2.6.1), DN-syntax values as DNs.
func (e *entry) evaluateLeaf(f *ldapfilter.Filter) tri {
	if f.Kind == ldapfilter.Extensible && (f.Attr == "" || (f.MatchingRule != "" && (f.DNAttributes || (f.MatchingRule != ruleBitAnd && f.MatchingRule != ruleBitOr)))) {
		return triUndefined
	}
	names, ok := e.schemaAttrs(f.Attr)
	if !ok {
		return triUndefined
	}
	out := triFalse
	for _, n := range names {
		g := *f
		g.Attr = n
		switch e.leafAs(&g) {
		case triTrue:
			return triTrue
		case triUndefined:
			out = triUndefined
		case triFalse:
		}
	}
	return out
}

// leafAs evaluates a leaf on the attribute it names.
func (e *entry) leafAs(f *ldapfilter.Filter) tri {
	switch {
	case f.Kind == ldapfilter.Extensible && f.MatchingRule == "":
		r := e.assertEqual(f.Attr, f.Value)
		if r != triTrue && f.DNAttributes && e.dnHas(f.Attr, f.Value) {
			return triTrue
		}
		return r
	case f.Kind == ldapfilter.Equality || f.Kind == ldapfilter.Approx:
		return e.assertEqual(f.Attr, f.Value)
	case f.Kind == ldapfilter.Substring:
		return triOf(e.spacedSubstring(f))
	default:
		return triOf(e.matches(f))
	}
}

// assertEqual is the equality of attr and value: DN-syntax attributes as
// DNs (Undefined for a value that is no DN), objectCategory by class name
// as well, any other with insignificant spaces.
func (e *entry) assertEqual(attr, value string) tri {
	if dnAttrs[strings.ToLower(attr)] {
		if _, ok := canonicalFilterDN(value); !ok {
			return triUndefined
		}
		return triOf(e.equal(attr, value))
	}
	if strings.EqualFold(attr, "objectCategory") {
		return triOf(e.equal(attr, value))
	}
	return triOf(e.spacedEqual(attr, value))
}

func triOf(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

// attrNames groups the names and OIDs of the attributes the matcher knows
// (RFC 4512, 4519, 4524, 2798), the usual name first.
var attrNames = func() map[string][]string {
	groups := [][]string{
		{"objectclass", "2.5.4.0"},
		{"cn", "commonname", "2.5.4.3"},
		{"sn", "surname", "2.5.4.4"},
		{"c", "countryname", "2.5.4.6"},
		{"l", "localityname", "2.5.4.7"},
		{"st", "stateorprovincename", "2.5.4.8"},
		{"street", "streetaddress", "2.5.4.9"},
		{"o", "organizationname", "2.5.4.10"},
		{"ou", "organizationalunitname", "2.5.4.11"},
		{"title", "2.5.4.12"},
		{"description", "2.5.4.13"},
		{"telephonenumber", "2.5.4.20"},
		{"member", "2.5.4.31"},
		{"givenname", "gn", "2.5.4.42"},
		{"uid", "userid", "0.9.2342.19200300.100.1.1"},
		{"mail", "rfc822mailbox", "0.9.2342.19200300.100.1.3"},
		{"dc", "domaincomponent", "0.9.2342.19200300.100.1.25"},
		{"employeenumber", "2.16.840.1.113730.3.1.3"},
		{"employeetype", "2.16.840.1.113730.3.1.4"},
		{"displayname", "2.16.840.1.113730.3.1.241"},
	}
	m := map[string][]string{}
	for _, g := range groups {
		var names []string
		for _, n := range g {
			if !isNumericOID(n) {
				names = append(names, n)
			}
		}
		for _, n := range g {
			m[n] = names
		}
	}
	return m
}()

// isNumericOID reports whether an attribute description is a numeric OID
// (a descr starts with a letter, RFC 4512).
func isNumericOID(a string) bool {
	return a != "" && a[0] >= '0' && a[0] <= '9'
}

// schemaAttrs returns the names under which the entry holds attribute a:
// those of its names that have values when the matcher knows it (its usual
// name when none has), a itself otherwise, and false for an OID the
// matcher does not know (a directory evaluates a filter on an unrecognized
// attribute to Undefined).
func (e *entry) schemaAttrs(a string) ([]string, bool) {
	l := strings.ToLower(a)
	names, ok := attrNames[l]
	if !ok {
		return []string{a}, !isNumericOID(l)
	}
	var have []string
	for _, n := range names {
		if len(e.get(n)) > 0 {
			have = append(have, n)
		}
	}
	if len(have) == 0 {
		return names[:1], true
	}
	return have, true
}

// sameAttr reports whether a and b name the same attribute.
func sameAttr(a, b string) bool {
	la, lb := strings.ToLower(a), strings.ToLower(b)
	if la == lb {
		return true
	}
	na, oka := attrNames[la]
	nb, okb := attrNames[lb]
	return oka && okb && na[0] == nb[0]
}

// spaceFold drops surrounding white space and folds internal runs to one
// space (RFC 4518 insignificant space handling).
func spaceFold(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// collapseSpaces folds runs of white space to one space (a substring
// piece keeps its surrounding space).
func collapseSpaces(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

func (e *entry) spacedEqual(attr, value string) bool {
	w := spaceFold(value)
	for _, v := range e.get(attr) {
		if strings.EqualFold(spaceFold(v), w) {
			return true
		}
	}
	return false
}

func (e *entry) spacedSubstring(f *ldapfilter.Filter) bool {
	g := *f
	g.Initial, g.Final = collapseSpaces(f.Initial), collapseSpaces(f.Final)
	g.Any = make([]string, len(f.Any))
	for i, a := range f.Any {
		g.Any[i] = collapseSpaces(a)
	}
	for _, v := range e.get(f.Attr) {
		if substringMatch(strings.ToLower(spaceFold(v)), &g) {
			return true
		}
	}
	return false
}

// dnHas reports whether an RDN of the entry's DN holds attr = value (the
// dnAttributes part of an extensible match).
func (e *entry) dnHas(attr, value string) bool {
	dn, err := ldapfilter.ParseDN(e.dn)
	if err != nil {
		return false
	}
	w := spaceFold(value)
	for _, r := range dn.RDNs {
		for _, a := range r.AVAs {
			if sameAttr(a.Type, attr) && !a.Hex && strings.EqualFold(spaceFold(a.Value), w) {
				return true
			}
		}
	}
	return false
}

func (e *entry) ordering(f *ldapfilter.Filter, ok func(int) bool) bool {
	for _, v := range e.get(f.Attr) {
		if ok(compareValues(v, f.Value)) {
			return true
		}
	}
	return false
}

func compareValues(a, b string) int {
	ai, errA := strconv.ParseInt(a, 10, 64)
	bi, errB := strconv.ParseInt(b, 10, 64)
	if errA == nil && errB == nil {
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		}
		return 0
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

func (e *entry) extensible(f *ldapfilter.Filter) bool {
	switch f.MatchingRule {
	case ruleBitAnd, ruleBitOr:
		mask, err := strconv.ParseInt(f.Value, 10, 64)
		if err != nil || f.Attr == "" {
			return false
		}
		for _, v := range e.get(f.Attr) {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				continue
			}
			if f.MatchingRule == ruleBitAnd && n&mask == mask || f.MatchingRule == ruleBitOr && n&mask != 0 {
				return true
			}
		}
		return false
	case "":
		return f.Attr != "" && e.equal(f.Attr, f.Value)
	}
	return false
}

func substringMatch(v string, f *ldapfilter.Filter) bool {
	if ini := strings.ToLower(f.Initial); ini != "" {
		if !strings.HasPrefix(v, ini) {
			return false
		}
		v = v[len(ini):]
	}
	for _, mid := range f.Any {
		a := strings.ToLower(mid)
		i := indexOf(v, a)
		if i < 0 {
			return false
		}
		v = v[i+len(a):]
	}
	if fin := strings.ToLower(f.Final); fin != "" {
		return strings.HasSuffix(v, fin)
	}
	return true
}

// parseDN and indexOf are the primitives whose number of calls bounds the
// cost of the matcher: one DN parse per value, one substring search per
// '*' part. Tests count the calls through these variables.
var (
	parseDN = ldapfilter.ParseDN
	indexOf = strings.Index
)

// filterDNCache memoizes the canonical form of DN assertion values: a
// filter with many member/memberOf terms is evaluated against every entry
// of a result, and every evaluation would parse the same values again.
// Bounded in entries and in value size; a full cache is dropped as a whole
// (assertion values come from clients, so nothing is kept per client).
var filterDNCache = struct {
	sync.RWMutex
	m map[string]string
}{m: map[string]string{}}

const (
	filterDNCacheMax    = 4096
	filterDNCacheMaxLen = 512
)

// canonicalFilterDN returns the canonical form of a DN assertion value;
// ok is false when the value is not a valid DN.
func canonicalFilterDN(value string) (string, bool) {
	if len(value) > filterDNCacheMaxLen {
		dn, err := parseDN(value)
		if err != nil {
			return "", false
		}
		return dn.Canonical(), true
	}
	filterDNCache.RLock()
	w, hit := filterDNCache.m[value]
	filterDNCache.RUnlock()
	if hit {
		return w, w != ""
	}
	dn, err := parseDN(value)
	if err == nil {
		w = dn.Canonical()
	}
	filterDNCache.Lock()
	if len(filterDNCache.m) >= filterDNCacheMax {
		filterDNCache.m = make(map[string]string, filterDNCacheMax)
	}
	filterDNCache.m[value] = w
	filterDNCache.Unlock()
	return w, w != ""
}
