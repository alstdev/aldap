package vdir

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/cache"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// The scenario of ТЗ 2.6: CN=Users holds the Helpdesk staff (directly and
// through a nested group) and an outsider; a profile takes OU=Office whole
// and CN=Users only for Helpdesk members.
const (
	usersCN     = "CN=Users,DC=test,DC=aldap"
	officeOU    = "OU=Office,DC=test,DC=aldap"
	branchOU    = "OU=Branch,DC=test,DC=aldap"
	helpdeskDN  = "CN=Helpdesk," + usersCN
	hdNestedDN  = "CN=HD Nested," + usersCN
	outsidersDN = "CN=Outsiders," + usersCN
	hdDirectDN  = "CN=HD Direct," + usersCN
	hdInnerDN   = "CN=HD Inner," + usersCN
	outSideDN   = "CN=Out Side," + usersCN
	hdFilter    = "(memberOf:1.2.840.113556.1.4.1941:=" + helpdeskDN + ")"
)

func srcUser(dn, given, sn, sam string, groups ...string) *testdir.Entry {
	cn := given + " " + sn
	e := &testdir.Entry{DN: dn, Attrs: []testdir.Attribute{
		{Name: "objectClass", Values: []string{"top", "person", "organizationalPerson", "user"}},
		{Name: "cn", Values: []string{cn}}, {Name: "sn", Values: []string{sn}}, {Name: "givenName", Values: []string{given}},
		{Name: "displayName", Values: []string{cn}}, {Name: "sAMAccountName", Values: []string{sam}},
		{Name: "userPrincipalName", Values: []string{sam + "@test.aldap"}}, {Name: "mail", Values: []string{sam + "@test.aldap"}},
		{Name: "objectCategory", Values: []string{"CN=Person,CN=Schema,CN=Configuration,DC=test,DC=aldap"}},
		{Name: "userAccountControl", Values: []string{"512"}}, {Name: "department", Values: []string{"Support"}},
		{Name: "objectGUID", Values: []string{sam + "-guid-0001"}}, {Name: "userPassword", Values: []string{sam + "-pass"}},
	}}
	if len(groups) > 0 {
		e.Set("memberOf", groups...)
	}
	return e
}

func srcGroup(dn, cn string, members []string, memberOf ...string) *testdir.Entry {
	e := &testdir.Entry{DN: dn, Attrs: []testdir.Attribute{
		{Name: "objectClass", Values: []string{"top", "group"}}, {Name: "cn", Values: []string{cn}},
		{Name: "sAMAccountName", Values: []string{cn}},
		{Name: "objectCategory", Values: []string{"CN=Group,CN=Schema,CN=Configuration,DC=test,DC=aldap"}},
		{Name: "groupType", Values: []string{"-2147483646"}}, {Name: "member", Values: members},
	}}
	if len(memberOf) > 0 {
		e.Set("memberOf", memberOf...)
	}
	return e
}

func sourcesEntries() []*testdir.Entry {
	return []*testdir.Entry{
		srcGroup(helpdeskDN, "Helpdesk", []string{hdDirectDN, hdNestedDN}),
		srcGroup(hdNestedDN, "HD Nested", []string{hdInnerDN}, helpdeskDN),
		srcGroup(outsidersDN, "Outsiders", []string{outSideDN}),
		srcUser(hdDirectDN, "HD", "Direct", "hd.direct", helpdeskDN),
		srcUser(hdInnerDN, "HD", "Inner", "hd.nested", hdNestedDN),
		srcUser(outSideDN, "Out", "Side", "out.side", outsidersDN),
	}
}

// withSources: OU=Office whole, CN=Users for Helpdesk only; out.side is
// named in an ad_groups group, by every include form, and lies under the
// bases of a group (ТЗ 2.6.1).
func withSources(p *config.Profile) {
	p.Bases = nil
	p.Sources = []config.ProfileSource{{Base: officeOU}, {Base: usersCN, Filter: hdFilter}}
	p.NestedGroups = true
	p.UserBind.RequireMembership = true
	p.Groups = map[string]config.Group{
		"virola-users": {Description: "All", ObjectClass: "groupOfNames"},
		"ad":           {ObjectClass: "groupOfNames", Members: config.GroupMembers{ADGroups: []string{outsidersDN, helpdeskDN}}},
		"named": {ObjectClass: "groupOfNames", Members: config.GroupMembers{Include: []string{
			"out.side", "out.side@test.aldap", outSideDN, "hd.direct", "alice.adams"}}},
		"wide": {ObjectClass: "groupOfNames", Members: config.GroupMembers{Bases: []string{"DC=test,DC=aldap"}, Filter: "(sn=*)"}},
		// Bases strictly inside the filtered source.
		"pinpoint": {ObjectClass: "groupOfNames", Members: config.GroupMembers{Bases: []string{outSideDN, hdDirectDN}}},
	}
}

// withSourcesAndBases is withSources with OU=Office given as a base.
func withSourcesAndBases(p *config.Profile) {
	withSources(p)
	p.Bases = []string{officeOU}
	p.Sources = p.Sources[1:]
}

// uids returns the sorted, lower-cased uid values of user entries.
func uids(es []listener.Entry) []string {
	var out []string
	for _, e := range es {
		for _, v := range attr(e, "uid") {
			out = append(out, strings.ToLower(v))
		}
	}
	sort.Strings(out)
	return out
}

// leaks reports whether any entry names an account that must stay hidden.
func leaks(es []listener.Entry, hidden ...string) string {
	for _, e := range es {
		text := strings.ToLower(e.DN)
		for _, a := range e.Attrs {
			text += "\n" + strings.ToLower(strings.Join(a.Values, "\n"))
		}
		for _, h := range hidden {
			if strings.Contains(text, strings.ToLower(h)) {
				return e.DN + " names " + h
			}
		}
	}
	return ""
}

// hiddenNames are the strings by which out.side (and the CN=Users
// accounts outside Helpdesk) could show up in an answer.
var hiddenNames = []string{"out.side", "Out Side", "administrator", "svc-aldap", "svc-admin"}

// checkSelection asserts what a client sees of the sources profile: the
// Helpdesk staff and OU=Office, never out.side, wherever it is asked for.
func checkSelection(t *testing.T, f *fixture, label string) {
	t.Helper()
	_, es := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid", "mail", "memberOf")
	got := uids(es)
	for _, want := range []string{"hd.direct", "hd.nested", "alice.adams", "bob.brown"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s: users lack %s: %v", label, want, got)
		}
	}
	if slices.Contains(got, "olga.owens") || len(got) != 14 {
		t.Errorf("%s: users = %d %v", label, len(got), got)
	}
	if l := leaks(es, hiddenNames...); l != "" {
		t.Errorf("%s: %s", label, l)
	}
	for _, q := range []struct {
		base  string
		scope listener.Scope
	}{{usersDN, listener.ScopeSub}, {usersDN, listener.ScopeOne}, {vb, listener.ScopeSub}} {
		for _, flt := range []string{"(uid=out.side)", "(mail=out.side@test.aldap)", "(cn=Out*)", "(objectClass=*)"} {
			_, es := f.search(t, q.base, q.scope, flt, "uid", "mail", "cn")
			if l := leaks(es, hiddenNames...); l != "" {
				t.Errorf("%s: %s %d %s: %s", label, q.base, q.scope, flt, l)
			}
		}
	}
	// Reading the virtual DN: the same answer as for an account that does
	// not exist at all.
	for _, scope := range []listener.Scope{listener.ScopeBase, listener.ScopeOne, listener.ScopeSub} {
		res, es := f.search(t, "cn=out.side,"+usersDN, scope, "(objectClass=*)")
		none, nes := f.search(t, "cn=no.such.account,"+usersDN, scope, "(objectClass=*)")
		if res.Code != none.Code || res.Diagnostic != none.Diagnostic || len(es) != 0 || len(nes) != 0 {
			t.Errorf("%s: read out.side scope %d = %v %v, unknown account %v", label, scope, res, dns(es), none)
		}
	}
	if res, es := f.search(t, "cn=hd.nested,"+usersDN, listener.ScopeBase, "(objectClass=*)"); res.Code != 0 || len(es) != 1 {
		t.Errorf("%s: read hd.nested = %v %v", label, res, dns(es))
	}
	// Groups: out.side is in none, whichever way it was named.
	_, gs := f.search(t, groupsDN, listener.ScopeSub, "(objectClass=*)", "member", "cn")
	members := map[string][]string{}
	for _, g := range gs {
		var ms []string
		for _, m := range attr(g, "member") {
			ms = append(ms, strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(m, "cn="), ","+usersDN)))
		}
		sort.Strings(ms)
		members[strings.Join(attr(g, "cn"), "")] = ms
	}
	if l := leaks(gs, hiddenNames...); l != "" {
		t.Errorf("%s: groups: %s", label, l)
	}
	if got := strings.Join(members["ad"], ","); got != "hd.direct,hd.nested" {
		t.Errorf("%s: ad group = %s", label, got)
	}
	if got := strings.Join(members["named"], ","); got != "alice.adams,hd.direct" {
		t.Errorf("%s: named group = %s", label, got)
	}
	if got := strings.Join(members["pinpoint"], ","); got != "hd.direct" {
		t.Errorf("%s: pinpoint group = %s", label, got)
	}
	// The default group (members.bases = the subtrees of the profile) is
	// the selection. The group over the whole domain selects outside the
	// filtered source as before sources existed (OU=Branch included) and
	// inside CN=Users through the Helpdesk filter only.
	sel := uidsOf(t, f)
	if got := strings.Join(members["virola-users"], ","); got != strings.Join(sel, ",") {
		t.Errorf("%s: group virola-users = %s, want %v", label, got, sel)
	}
	for _, u := range append(slices.Clone(sel), "olga.owens", "vera.vance") {
		if !slices.Contains(members["wide"], u) {
			t.Errorf("%s: group wide lacks %s: %v", label, u, members["wide"])
		}
	}
	// memberOf of the users and a filter on it.
	_, es = f.search(t, usersDN, listener.ScopeSub, "(memberOf=cn=ad,"+groupsDN+")", "uid")
	if got := strings.Join(uids(es), ","); got != "hd.direct,hd.nested" {
		t.Errorf("%s: memberOf=ad = %s", label, got)
	}
}

func uidsOf(t *testing.T, f *fixture) []string {
	t.Helper()
	_, es := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid")
	return uids(es)
}

// TestSources_Selection: ТЗ 2.6.1–2.6.4 for both directory kinds and for
// the filtered subtree given next to bases.
func TestSources_Selection(t *testing.T) {
	for _, c := range []struct {
		name, kind string
		mut        func(p *config.Profile)
	}{
		{"ad", "ad", withSources},
		{"ad-bases", "ad", withSourcesAndBases},
		{"generic", "generic", withSources},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRecFixture(t, c.kind, c.mut, sourcesEntries()...)
			checkSelection(t, f.fixture, c.name)
		})
	}
}

// TestSources_Bind: with require_membership an account outside the
// selection cannot bind in any form; staff and OU=Office users can.
func TestSources_Bind(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	for i, c := range []struct {
		name, pw, reason string
		code             int
	}{
		{"out.side@test.aldap", "out.side-pass", "not_member", ldap.LDAPResultInvalidCredentials},
		{`TEST\out.side`, "out.side-pass", "not_member", ldap.LDAPResultInvalidCredentials},
		{"out.side", "out.side-pass", "not_member", ldap.LDAPResultInvalidCredentials},
		{"cn=out.side," + usersDN, "out.side-pass", string(upstream.ReasonUnknownAccount), ldap.LDAPResultInvalidCredentials},
		{"Administrator@test.aldap", "Administrator-pass", "not_member", ldap.LDAPResultInvalidCredentials},
		{"hd.direct@test.aldap", "hd.direct-pass", "", 0},
		{`TEST\hd.nested`, "hd.nested-pass", "", 0},
		{"cn=hd.nested," + usersDN, "hd.nested-pass", "", 0},
		{"alice.adams", "alice.adams-pass", "", 0},
	} {
		// A fresh rate-limit policy per case: the failures of one account
		// must not turn the next case into a block.
		f.rebuild(t, func(*Options) {})
		res := f.bind(t, testConn(fmt.Sprintf("192.0.2.%d", 20+i)), c.name, c.pw)
		if res.Code != c.code {
			t.Errorf("bind %s = %v, want %d", c.name, res, c.code)
			continue
		}
		if c.reason != "" {
			if e := f.ev.last(events.BindFail); e == nil || e.Reason != c.reason {
				t.Errorf("bind %s: bind_fail = %+v, want %s", c.name, e, c.reason)
			}
		}
	}
}

// TestSources_ClientCannotWiden: client filters, bases and scopes that try
// to reach the outsider (ТЗ 2.6.5).
func TestSources_ClientCannotWiden(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	filters := []string{
		"(|(objectClass=*)(uid=out.side))",
		"(!(memberOf=" + helpdeskDN + "))",
		"(memberOf=" + outsidersDN + ")",
		"(memberOf:1.2.840.113556.1.4.1941:=" + outsidersDN + ")",
		"(|(uid=*)(!(uid=*)))",
		"(sAMAccountName=out.side)",
		"(distinguishedName=" + outSideDN + ")",
		"(objectGUID=out.side-guid-0001)",
		"(|(&)(uid=out.side))",
		"(!(&))",
		"(userPrincipalName=out.side@test.aldap)",
	}
	bases := []string{usersDN, vb, groupsDN, "cn=out.side," + usersDN, usersCN, outSideDN, "DC=test,DC=aldap", ""}
	for _, base := range bases {
		for _, scope := range []listener.Scope{listener.ScopeBase, listener.ScopeOne, listener.ScopeSub} {
			for _, flt := range filters {
				_, es := f.search(t, base, scope, flt, "uid", "mail", "cn", "member", "memberOf", "distinguishedName")
				if l := leaks(es, hiddenNames...); l != "" {
					t.Errorf("%q %d %s: %s", base, scope, flt, l)
				}
			}
		}
	}
	// The test endpoint shows one request per source, each with its filter.
	r := f.d.Test(context.Background(), TestRequest{Base: usersDN, Scope: listener.ScopeSub, Filter: "(|(cn=HD*)(cn=Out*))"})
	if len(r.UpstreamRequests) != 2 || r.UpstreamRequests[0].Base != officeOU || r.UpstreamRequests[1].Base != usersCN ||
		strings.Contains(r.UpstreamRequests[0].Filter, "Helpdesk") || !strings.Contains(r.UpstreamRequests[1].Filter, hdFilter) ||
		r.UpstreamFilter != r.UpstreamRequests[0].Filter {
		t.Errorf("test endpoint requests = %+v", r.UpstreamRequests)
	}
	if got := strings.Join(uids(r.Entries), ","); got != "hd.direct,hd.nested" {
		t.Errorf("test endpoint entries = %s", got)
	}
	if !strings.Contains(r.String(), "# upstream_request: "+usersCN) {
		t.Errorf("test text lacks the requests:\n%s", r.String())
	}
}

// TestSources_EveryRequestFiltered: no request for users of the profile
// reaches CN=Users without the Helpdesk filter, on any path (ТЗ 2.4).
func TestSources_EveryRequestFiltered(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	checkSelection(t, f.fixture, "requests")
	f.bind(t, testConn("192.0.2.40"), "out.side@test.aldap", "out.side-pass")
	f.bind(t, testConn("192.0.2.41"), "cn=out.side,"+usersDN, "out.side-pass")
	if _, _, err := f.d.SyncReplica(context.Background()); err != nil {
		t.Fatal(err)
	}
	reqs := f.rec.take()
	under, identity, reads := 0, 0, 0
	for _, l := range reqs {
		parts := strings.Split(l, "|") // base|scope|filter|attrs|size; the filter may hold "|"
		base := strings.ToLower(parts[0])
		n := len(parts)
		filter, attrs, size := strings.Join(parts[2:n-2], "|"), parts[n-2], parts[n-1]
		if base != strings.ToLower(usersCN) && strings.HasSuffix(strings.ToLower(usersCN), base) {
			// Above CN=Users: only the members.bases of group "wide"
			// (DC=test), which drops what lies under CN=Users by DN and
			// reads CN=Users through the source (groupBaseMembers).
			if base != "dc=test,dc=aldap" || !strings.HasPrefix(filter, "(&(sn=*)") {
				t.Errorf("request above CN=Users: %s", l)
			}
			continue
		}
		if !strings.HasSuffix(base, strings.ToLower(usersCN)) {
			continue
		}
		// The rate-limit key of a bind name (resolveIdentity) is looked up
		// in every subtree without filters, as it always was without the
		// profile filter: only the account name is read and it never
		// reaches the client (docs/DECISIONS.md «Sources: bind identity»).
		if attrs == "sAMAccountName" && size == "2" && strings.HasPrefix(filter, "(|(sAMAccountName=") {
			identity++
			continue
		}
		// The directory's spelling of the filtered source base
		// (filteredSources): the container itself, no attribute.
		if base == strings.ToLower(usersCN) && parts[1] == "0" && filter == "(objectClass=*)" && attrs == "1.1" && size == "1" {
			reads++
			continue
		}
		under++
		if !strings.Contains(filter, hdFilter) {
			t.Errorf("request under CN=Users without the source filter: %s", l)
		}
	}
	if under == 0 || identity == 0 || reads == 0 {
		t.Fatalf("requests under CN=Users: %d filtered, %d identity, %d base reads", under, identity, reads)
	}
}

// TestSources_Replica: the replica holds and serves the selection only
// (ТЗ 2.6.1, replica).
func TestSources_Replica(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	rep := cache.NewReplica(cache.ReplicaOptions{Profile: "virola", Upstream: "ad-test", Interval: time.Hour, Events: f.ev, Logger: slog.New(slog.DiscardHandler)})
	f.rebuild(t, func(o *Options) { o.Replica = rep })
	if err := rep.Sync(context.Background(), f.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	if e := f.ev.last(events.ReplicaSynced); e == nil || e.Data["entries"] != 14 {
		t.Fatalf("replica_synced = %+v", e)
	}
	f.dc.Kill()
	checkSelection(t, f.fixture, "replica")
}

// TestSources_TTLCache: answers served from the TTL cache are the same
// selection (ТЗ 2.6.1, cache).
func TestSources_TTLCache(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	ttl := cache.NewTTL(cache.TTLOptions{TTL: time.Hour, MaxEntries: 1000})
	f.rebuild(t, func(o *Options) { o.Cache = ttl.Wrap(f.up) })
	checkSelection(t, f.fixture, "ttl-fill")
	f.d.InvalidateMembership()
	checkSelection(t, f.fixture, "ttl-hit")
	if e := f.ev.last(events.Search); e == nil || e.Data["cache_hit"] != true {
		t.Errorf("second pass not from the cache: %+v", e)
	}
}

// oracleSubtree lists the accounts under base that pass the profile
// filter, filter (the source's, may be empty) and NOT exclude_filter,
// without the code under test: the filters are concatenated as text.
func oracleSubtree(t *testing.T, up *upstream.Upstream, p *config.Profile, base, filter string) []string {
	t.Helper()
	text := "(&" + p.Filter + filter
	if p.ExcludeFilter != "" {
		text += "(!" + p.ExcludeFilter + ")"
	}
	text += ")"
	flt, err := ldapfilter.Parse(text)
	if err != nil {
		t.Fatalf("oracle filter %s: %v", text, err)
	}
	r, err := up.Search(context.Background(), upstream.SearchRequest{Base: base, Scope: upstream.ScopeSub, Filter: flt, Attrs: []string{"sAMAccountName"}})
	if err != nil {
		t.Fatalf("oracle search %s: %v", base, err)
	}
	out := make([]string, 0, len(r.Entries))
	for _, e := range r.Entries {
		out = append(out, strings.ToLower(e.First("sAMAccountName")))
	}
	return out
}

// oracle computes the users of a profile: the union over its subtrees.
func oracle(t *testing.T, up *upstream.Upstream, p *config.Profile) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, b := range p.Bases {
		for _, u := range oracleSubtree(t, up, p, b, "") {
			seen[u] = true
		}
	}
	for _, s := range p.Sources {
		for _, u := range oracleSubtree(t, up, p, s.Base, s.Filter) {
			seen[u] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// groupMembers maps each virtual group to its member uids.
func groupMembers(t *testing.T, f *fixture) map[string][]string {
	t.Helper()
	_, gs := f.search(t, groupsDN, listener.ScopeSub, "(objectClass=*)", "member", "cn")
	out := map[string][]string{}
	for _, g := range gs {
		var ms []string
		for _, m := range attr(g, "member") {
			ms = append(ms, strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(m, "cn="), ","+usersDN)))
		}
		sort.Strings(ms)
		out[strings.Join(attr(g, "cn"), "")] = ms
	}
	return out
}

// directory builds a directory of profile p over the fixture's upstream.
func (f *recFixture) directory(t *testing.T, p *config.Profile) *fixture {
	t.Helper()
	rules, err := profile.Compile("virola", p, f.ucfg, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
	if err != nil {
		t.Fatalf("compile %+v: %v", p.Sources, err)
	}
	ev := &sink{}
	d := New(rules, f.up, Options{Logger: slog.New(slog.DiscardHandler), Events: ev, Version: "test", StartTLS: true, MaxPagingStates: 2,
		Guard: testGuard(t, ev, nil), Sleep: func(context.Context, time.Duration) {}})
	return &fixture{dc: f.dc, up: f.up, d: d, ev: ev, cfg: p}
}

// TestSources_Oracle: the users the directory serves equal those of the
// independent oracle, with and without exclude_filter (ТЗ 2.6.6).
func TestSources_Oracle(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	for _, mut := range []func(p *config.Profile){
		withSources,
		withSourcesAndBases,
		func(p *config.Profile) { withSources(p); p.ExcludeFilter = "(sn=Inner)" },
		func(p *config.Profile) { withSources(p); p.Sources[0].Filter = "(department=Sales)" },
	} {
		p := baseProfile()
		mut(p)
		want := oracle(t, f.up, p)
		got := uidsOf(t, f.directory(t, p))
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%+v exclude %q:\n got %v\nwant %v", p.Sources, p.ExcludeFilter, got, want)
		}
	}
}

// TestSources_NarrowOnly: on generated configurations a profile with
// sources never shows more than the same profile with the same subtrees as
// bases (filters dropped), and exactly what the oracle selects (ТЗ 2.5.1).
func TestSources_NarrowOnly(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	subtrees := []string{officeOU, branchOU, usersCN}
	pool := []string{"", "", "(department=Sales)", "(memberOf=" + staffGroup + ")", hdFilter, "(!(sn=B*))",
		"(|(givenName=A*)(givenName=H*))", "(memberOf:1.2.840.113556.1.4.1941:=" + staffGroup + ")"}
	clientFilters := []string{"(objectClass=*)", "(uid=*a*)", "(|(uid=out.side)(uid=hd.direct)(uid=olga.owens))", "(!(uid=alice.adams))"}
	rng := rand.New(rand.NewPCG(16, 2))
	for n := range 30 {
		p := baseProfile()
		withSources(p)
		p.Sources = nil
		var bases []string
		for _, s := range subtrees {
			if rng.IntN(3) == 0 && len(bases) < 2 {
				continue
			}
			bases = append(bases, s)
			p.Sources = append(p.Sources, config.ProfileSource{Base: s, Filter: pool[rng.IntN(len(pool))]})
		}
		if rng.IntN(2) == 0 {
			p.ExcludeFilter = "(department=Finance)"
		}
		wide := *p
		wide.Sources = nil
		wide.Bases = bases
		df, dw := f.directory(t, p), f.directory(t, &wide)
		if got, want := uidsOf(t, df), oracle(t, f.up, p); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("config %d %+v: got %v, oracle %v", n, p.Sources, got, want)
		}
		for _, flt := range clientFilters {
			_, es := df.search(t, usersDN, listener.ScopeSub, flt, "uid")
			_, ws := dw.search(t, usersDN, listener.ScopeSub, flt, "uid")
			for _, u := range uids(es) {
				if !slices.Contains(uids(ws), u) {
					t.Errorf("config %d %+v %s: %s not in the bases profile", n, p.Sources, flt, u)
				}
			}
		}
		// Groups: never more members than with bases; nobody whom the
		// filter of a source rejects, through any group.
		var rejected []string
		for _, s := range p.Sources {
			if s.Filter == "" {
				continue
			}
			pass := oracleSubtree(t, f.up, p, s.Base, s.Filter)
			for _, u := range oracleSubtree(t, f.up, p, s.Base, "") {
				if !slices.Contains(pass, u) {
					rejected = append(rejected, u)
				}
			}
		}
		gw := groupMembers(t, dw)
		for g, ms := range groupMembers(t, df) {
			for _, u := range ms {
				if !slices.Contains(gw[g], u) {
					t.Errorf("config %d %+v: group %s has %s, not in the bases profile", n, p.Sources, g, u)
				}
				if slices.Contains(rejected, u) {
					t.Errorf("config %d %+v: group %s has %s, rejected by a source filter", n, p.Sources, g, u)
				}
			}
		}
	}
}

// spellingUpstream reads a search base the way a directory does: the OIDs
// and long names of the DN types, and x-dc (an alias ALDAP does not know),
// name the short types.
type spellingUpstream struct{ Searcher }

var spellingTypes = map[string]string{
	"2.5.4.3": "cn", "commonname": "cn", "2.5.4.11": "ou",
	"0.9.2342.19200300.100.1.25": "dc", "domaincomponent": "dc", "x-dc": "dc",
}

func (s spellingUpstream) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	if dn, err := ldapfilter.ParseDN(req.Base); err == nil {
		for i := range dn.RDNs {
			for j, a := range dn.RDNs[i].AVAs {
				if short, ok := spellingTypes[strings.ToLower(a.Type)]; ok {
					dn.RDNs[i].AVAs[j].Type = short
				}
			}
		}
		req.Base = dn.String()
	}
	return s.Searcher.Search(ctx, req)
}

// TestSources_DNSpellings: a filtered source or a group base written in
// another spelling of the same subtree (OID or long attribute types, other
// case) selects what the usual spelling does; a group base whose spelling
// ALDAP cannot relate to a filtered source never shows users that source
// rejects (audit F1).
func TestSources_DNSpellings(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	build := func(t *testing.T, p *config.Profile) *fixture {
		t.Helper()
		rules, err := profile.Compile("virola", p, f.ucfg, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		ev := &sink{}
		d := New(rules, spellingUpstream{f.up}, Options{Logger: slog.New(slog.DiscardHandler), Events: ev, Version: "test", StartTLS: true, MaxPagingStates: 2,
			Guard: testGuard(t, ev, nil), Sleep: func(context.Context, time.Duration) {}})
		return &fixture{dc: f.dc, up: f.up, d: d, ev: ev, cfg: p}
	}
	ref := baseProfile()
	withSources(ref)
	want := build(t, ref)
	wantUsers, wantGroups := uidsOf(t, want), groupMembers(t, want)
	pass := oracleSubtree(t, f.up, ref, usersCN, hdFilter)
	var rejected []string
	for _, u := range oracleSubtree(t, f.up, ref, usersCN, "") {
		if !slices.Contains(pass, u) {
			rejected = append(rejected, u)
		}
	}
	if !slices.Contains(rejected, "out.side") {
		t.Fatalf("fixture: rejected = %v", rejected)
	}
	same := map[string]func(p *config.Profile){
		"source with an OID type": func(p *config.Profile) { p.Sources[1].Base = "2.5.4.3=Users,DC=test,DC=aldap" },
		"source with long names":  func(p *config.Profile) { p.Sources[1].Base = "commonName=USERS,domainComponent=Test,DC=aldap" },
		"group base with OID types": func(p *config.Profile) {
			setGroupBases(p, "wide", "0.9.2342.19200300.100.1.25=test,0.9.2342.19200300.100.1.25=aldap")
		},
	}
	for name, mut := range same {
		t.Run(name, func(t *testing.T) {
			p := baseProfile()
			withSources(p)
			mut(p)
			d := build(t, p)
			if got := uidsOf(t, d); strings.Join(got, ",") != strings.Join(wantUsers, ",") {
				t.Errorf("users %v, want %v", got, wantUsers)
			}
			if got := groupMembers(t, d); fmt.Sprint(got) != fmt.Sprint(wantGroups) {
				t.Errorf("groups %v, want %v", got, wantGroups)
			}
		})
	}
	// x-dc is unknown to ALDAP: the group base is not seen to contain the
	// filtered source, so its members there are missing, never unfiltered.
	p := baseProfile()
	withSources(p)
	setGroupBases(p, "wide", "x-dc=test,x-dc=aldap")
	got := groupMembers(t, build(t, p))["wide"]
	if len(got) == 0 {
		t.Fatal("wide group is empty: the base was not searched")
	}
	for _, u := range rejected {
		if slices.Contains(got, u) {
			t.Errorf("wide group has %s, rejected by the source filter: %v", u, got)
		}
	}
	for _, u := range got {
		if !slices.Contains(wantGroups["wide"], u) {
			t.Errorf("wide group has %s, not a member with the usual spelling", u)
		}
	}
}

// setGroupBases replaces members.bases of group g.
func setGroupBases(p *config.Profile, g string, bases ...string) {
	gc := p.Groups[g]
	gc.Members.Bases = bases
	p.Groups[g] = gc
}
