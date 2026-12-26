package vdir

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

const (
	ownBase   = "dc=example,dc=org"
	ownPeople = "ou=people," + ownBase
	ownStaff  = "cn=staff,ou=groups," + ownBase
	ownTeam   = "cn=team,ou=groups," + ownBase
)

// ownUser is a user entry as the own directory gives it to profiles.
func ownUser(uid, uuid string, groups []string, state map[string][]string) OwnEntry {
	attrs := map[string][]string{
		"objectClass": {"top", "person", "organizationalPerson", "inetOrgPerson"},
		"uid":         {uid}, "cn": {uid + " Example"}, "sn": {"Example"},
		"mail": {uid + "@example.org"}, "entryUUID": {uuid}, "memberOf": groups,
	}
	for k, v := range state {
		attrs[k] = v
	}
	return OwnEntry{DN: "uid=" + uid + "," + ownPeople, Attrs: attrs}
}

// ownEntries: ann and bob are active, cid is disabled, dee has expired;
// team holds ann and cid, staff holds team (nested) and bob.
func ownEntries(now time.Time) []OwnEntry {
	expired := now.Add(-time.Hour).UTC().Format(dirstate.GeneralizedTime)
	cid := ownUser("cid", "00000000-0000-4000-8000-000000000003", []string{ownTeam, ownStaff}, map[string][]string{dirstate.AttrOwnDisabled: {"TRUE"}})
	cid.NoAccess = true
	dee := ownUser("dee", "00000000-0000-4000-8000-000000000004", nil, map[string][]string{dirstate.AttrOwnExpires: {expired}})
	dee.NoAccess = true
	return []OwnEntry{
		{DN: ownPeople, Attrs: map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"people"}}},
		ownUser("ann", "00000000-0000-4000-8000-000000000001", []string{ownTeam, ownStaff}, nil),
		ownUser("bob", "00000000-0000-4000-8000-000000000002", []string{ownStaff}, nil),
		cid, dee,
		{DN: ownTeam, Attrs: map[string][]string{"objectClass": {"top", "groupOfNames"}, "cn": {"team"}, "member": {"uid=ann," + ownPeople}}},
		{DN: ownStaff, Attrs: map[string][]string{"objectClass": {"top", "groupOfNames"}, "cn": {"staff"}, "member": {ownTeam, "uid=bob," + ownPeople}}},
	}
}

// ownFixture is a profile of the own directory as the daemon builds it in
// server.mode = standalone: auth = local over the copy of an Own source.
func ownFixture(t *testing.T, mut func(p *config.Profile)) (*fixture, *fakeLocal) {
	t.Helper()
	own := NewOwn()
	own.Set(ownEntries(time.Now()))
	p := config.DefaultProfile()
	p.Listen = []string{":636"}
	p.VirtualBase = vb
	p.Bases = []string{ownPeople}
	p.Filter = config.DefaultOwnFilter
	p.RDNAttr = "uid"
	p.Auth, p.Cache.Mode = "local", "replica"
	p.Attrs.Allow = []string{"uid", "cn", "mail", "memberOf", "entryUUID", "objectClass"}
	p.NestedGroups = true
	p.Groups = map[string]config.Group{"everyone": {ObjectClass: "groupOfNames", Members: config.GroupMembers{ADGroups: []string{ownStaff}}}}
	if mut != nil {
		mut(p)
	}
	rules, err := profile.Compile("app", p, &config.Upstream{Kind: "generic"}, profile.Options{Argon2: fastArgon})
	if err != nil {
		t.Fatal(err)
	}
	ev := &sink{}
	d := New(rules, own, Options{Logger: slog.New(slog.DiscardHandler), Events: ev, Version: "test", Guard: testGuard(t, ev, func(c *config.Ratelimit) {
		c.NegativeCacheTTL = 0
		c.Account.MaxFailures = 100
		c.IP.MaxFailures = 1000
	}), Sleep: func(context.Context, time.Duration) {}})
	t.Cleanup(func() { ev.check(t) })
	d.o.Access = &AccessOptions{Own: true}
	d.o.Keys = func() dirstate.KeyScheme { return dirstate.KeyScheme{Attr: dirstate.OwnIDAttr} }
	fl := &fakeLocal{pw: map[string]string{}, app: map[string]string{}, code: map[string]string{}}
	d.o.Store = storeState(false)
	d.o.Local = &LocalOptions{Passwords: fl, Transition: func() time.Time { return time.Time{} }}
	f := &fixture{d: d, ev: ev, cfg: p}
	data, n, err := d.SyncReplica(context.Background())
	if err != nil || n != 4 {
		t.Fatalf("sync: %v, %d accounts (want 4: the copy keeps the accounts without access)", err, n)
	}
	d.o.Replica = staticReplica{data: data}
	return f, fl
}

// ownBind binds and returns the result and the bind_fail reason.
func (f *fixture) ownBind(t *testing.T, name, pw string) (listener.Result, string) {
	t.Helper()
	f.ev.mu.Lock()
	n := len(f.ev.ev)
	f.ev.mu.Unlock()
	res := f.d.Bind(context.Background(), &listener.Conn{}, name, []byte(pw))
	f.ev.mu.Lock()
	defer f.ev.mu.Unlock()
	for _, e := range f.ev.ev[n:] {
		if e.Event == events.BindFail {
			return res, e.Reason
		}
	}
	return res, ""
}

// TestOwn_SearchAndMembership covers TESTING 104 and 109 on the profile
// side: users of the own directory with memberOf as the directory gives
// it, accounts without access left out of the answer and of the virtual
// group built from a group of the own directory with its nested group.
func TestOwn_SearchAndMembership(t *testing.T) {
	t.Parallel()
	f, _ := ownFixture(t, nil)
	res, es := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid", "memberOf")
	if res.Code != ldap.LDAPResultSuccess {
		t.Fatal(res)
	}
	uids := make([]string, 0, len(es))
	for _, e := range es {
		uids = append(uids, attr(e, "uid")...)
	}
	slices.Sort(uids)
	if !slices.Equal(uids, []string{"ann", "bob"}) {
		t.Fatalf("users = %v, want ann and bob (cid is disabled, dee has expired)", uids)
	}
	_, es = f.search(t, "cn=everyone,"+groupsDN, listener.ScopeBase, "(objectClass=*)", "member")
	if len(es) != 1 {
		t.Fatalf("virtual group: %v", es)
	}
	members := attr(es[0], "member")
	slices.Sort(members)
	if want := []string{"cn=ann," + usersDN, "cn=bob," + usersDN}; !slices.Equal(members, want) {
		t.Errorf("members = %v, want %v (nested team, without the disabled cid)", members, want)
	}
	for _, name := range []string{"cid", "dee"} {
		if _, es := f.search(t, usersDN, listener.ScopeSub, "(uid="+name+")"); len(es) != 0 {
			t.Errorf("%s is found by a filter on its name", name)
		}
	}
}

// TestOwn_Bind covers TESTING 109: a bind by DN, uid and mail with an own
// password; the disabled and the expired accounts are refused with their
// reason, an unknown name as unknown; the own directory is never asked
// for a directory bind.
func TestOwn_Bind(t *testing.T) {
	t.Parallel()
	f, fl := ownFixture(t, nil)
	for _, uid := range []string{"ann", "cid", "dee"} {
		fl.pw[f.key(t, uid)] = ownPW
	}
	if f.key(t, "ann") != dirstate.IDKey("00000000-0000-4000-8000-000000000001") {
		t.Fatal("the record key of an account of the own directory is not its entryUUID")
	}
	for _, name := range []string{"ann", "ANN", "ann@example.org", "cn=ann," + usersDN} {
		if res, reason := f.ownBind(t, name, ownPW); res.Code != ldap.LDAPResultSuccess {
			t.Errorf("%s: %v %q", name, res, reason)
		}
	}
	for _, tt := range []struct{ name, pw, reason string }{
		{"ann", "wrong-password-1", string(upstream.ReasonInvalidPassword)},
		{"cid", ownPW, dirstate.ReasonDisabled},
		{"dee", ownPW, dirstate.ReasonExpired},
		{"nobody", ownPW, string(upstream.ReasonUnknownAccount)},
	} {
		res, reason := f.ownBind(t, tt.name, tt.pw)
		if res.Code != ldap.LDAPResultInvalidCredentials || reason != tt.reason {
			t.Errorf("%s: %v reason %q, want invalidCredentials %q", tt.name, res, reason, tt.reason)
		}
	}
}

// TestOwn_Source: the source answers like a directory (scopes, size
// limit, projection), shows an account without access only to a request
// for its access state, and refuses directory binds.
func TestOwn_Source(t *testing.T) {
	t.Parallel()
	own := NewOwn()
	own.Set(append(ownEntries(time.Now()), OwnEntry{DN: "not a dn"}))
	if own.Len() != 7 {
		t.Fatalf("Len = %d, want 7 (the bad DN is left out)", own.Len())
	}
	ctx := context.Background()
	count := func(req upstream.SearchRequest) int {
		t.Helper()
		r, err := own.Search(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return len(r.Entries)
	}
	for _, tt := range []struct {
		name string
		req  upstream.SearchRequest
		want int
	}{
		{"subtree", upstream.SearchRequest{Base: ownBase, Scope: upstream.ScopeSub}, 5},
		{"one", upstream.SearchRequest{Base: ownPeople, Scope: upstream.ScopeOne}, 2},
		{"base", upstream.SearchRequest{Base: "uid=ann," + ownPeople, Scope: upstream.ScopeBase}, 1},
		{"no_access_hidden", upstream.SearchRequest{Base: "uid=cid," + ownPeople, Scope: upstream.ScopeBase}, 0},
		{"with_state", upstream.SearchRequest{Base: ownPeople, Scope: upstream.ScopeOne, Attrs: []string{"uid", "ALDAPACCOUNTDISABLED"}}, 4},
	} {
		if got := count(tt.req); got != tt.want {
			t.Errorf("%s: %d entries, want %d", tt.name, got, tt.want)
		}
	}
	r, err := own.Search(ctx, upstream.SearchRequest{Base: ownPeople, Scope: upstream.ScopeOne, SizeLimit: 1, Attrs: []string{"cn"}})
	if err != nil || !r.Truncated || len(r.Entries) != 1 || len(r.Entries[0].Attrs) != 1 {
		t.Errorf("size limit and projection: %+v %v", r, err)
	}
	if _, err := own.Search(ctx, upstream.SearchRequest{Base: "not a dn"}); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		t.Errorf("bad base: %v", err)
	}
	if err := own.UserBind(ctx, "uid=ann,"+ownPeople, "x"); !errors.Is(err, ErrOwnBind) {
		t.Errorf("UserBind = %v", err)
	}
	if own.Name() != "directory" {
		t.Error(own.Name())
	}
}

// TestOwn_SearchBase_SameAsScan: a base search finds through the index of
// canonical DNs exactly the entries, in the same order, that a scan of the
// whole snapshot with DN.Equal finds, whatever spelling the request or the
// entry uses.
func TestOwn_SearchBase_SameAsScan(t *testing.T) {
	t.Parallel()
	entries := []OwnEntry{
		{DN: "cn=Team,ou=groups," + ownBase},
		{DN: "commonName=team, OU=Groups, DC=Example, DC=Org"},
		{DN: "2.5.4.3=TEAM,ou=groups," + ownBase, NoAccess: true},
		{DN: "cn=a\\,b,ou=groups," + ownBase},
		{DN: "cn=a,b=c,ou=groups," + ownBase},
		{DN: "cn=a\\,b=c,ou=groups," + ownBase},
		{DN: "cn=x+sn=y,ou=people," + ownBase},
		{DN: "uid=  ann   lee ,ou=people," + ownBase},
		{DN: "uid=ＡＮＮ,ou=people," + ownBase},
		{DN: ownBase},
	}
	own := NewOwn()
	own.Set(entries)
	bases := []string{
		"cn=team,ou=groups," + ownBase, "CN=TEAM,OU=GROUPS,DC=EXAMPLE,DC=ORG", "cn=a\\,b,ou=groups," + ownBase,
		"cn=a\\2cb,ou=groups," + ownBase, "cn=a,b=c,ou=groups," + ownBase, "cn=a\\,b=c,ou=groups," + ownBase, "sn=y+cn=x,ou=people," + ownBase,
		"uid=ann lee,ou=people," + ownBase, "uid=ann,ou=people," + ownBase, ownBase, "dc=org", "cn=none," + ownBase,
	}
	found := 0
	for _, state := range []bool{false, true} {
		for _, b := range bases {
			bdn, err := ldapfilter.ParseDN(b)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, e := range entries {
				dn, err := ldapfilter.ParseDN(e.DN)
				if err == nil && dn.Equal(bdn) && (state || !e.NoAccess) {
					want = append(want, e.DN)
				}
			}
			req := upstream.SearchRequest{Base: b, Scope: upstream.ScopeBase}
			if state {
				req.Attrs = []string{dirstate.AttrOwnDisabled}
			}
			r, err := own.Search(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range r.Entries {
				got = append(got, e.DN)
			}
			found += len(want)
			if !slices.Equal(got, want) {
				t.Errorf("base %q (state %v): %q, want %q", b, state, got, want)
			}
		}
	}
	// Spellings of one DN: the team entries (two, three with the state),
	// the units, the two DNs of one canonical form, the folded values.
	if found != 26 {
		t.Errorf("%d entries found in all, want 26", found)
	}
}

// BenchmarkOwn_SearchBase: a base search of a snapshot of 10,000 users.
func BenchmarkOwn_SearchBase(b *testing.B) {
	entries := make([]OwnEntry, 0, 10000)
	for i := range 10000 {
		entries = append(entries, ownUser(fmt.Sprintf("user%05d", i), fmt.Sprintf("00000000-0000-4000-8000-%012d", i), nil, nil))
	}
	own := NewOwn()
	own.Set(entries)
	req := upstream.SearchRequest{Base: "uid=user05000," + ownPeople, Scope: upstream.ScopeBase, Attrs: []string{"objectClass", "member"}}
	for b.Loop() {
		if r, err := own.Search(context.Background(), req); err != nil || len(r.Entries) != 1 {
			b.Fatal(r, err)
		}
	}
}
