package vdir

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// closeApp makes the application of the fixture one that gets no data of
// people and returns the count of its refusals.
func (f *fixture) closeApp(lookup time.Duration) *int {
	n := 0
	f.d.o.Closed, f.d.o.Refusals = true, func() { n++ }
	f.d.o.RequestTime = func() time.Duration { return lookup }
	return &n
}

// TestClosed_LocalBind is TESTING.md 597 for a profile that checks the
// passwords itself: every bind of a closed application gets the answer of a
// person without access to it, after the same hash computations and the same
// wait; the directory sees nothing, no failure is counted, and the event
// names the cause and the person.
func TestClosed_LocalBind(t *testing.T) {
	t.Parallel()
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	g, sl := localGuard(t, f)
	type answer struct {
		code   int
		text   string
		hashes int
	}
	bind := func(ip, name, pw string) (a answer, failed, blocked string, wait time.Duration) {
		t.Helper()
		fl.hashes()
		sl.take()
		res, failed, blocked := f.bindFrom(ip, name, pw)
		checks, dummies := fl.hashes()
		return answer{res.Code, res.Diagnostic, checks + dummies}, failed, blocked, sl.take()
	}
	other, failed, _, slow := bind("198.51.100.1", "nobody.here", ownPW)
	if other.code != ldap.LDAPResultInvalidCredentials || other.hashes == 0 || failed == "" {
		t.Fatalf("a person without access: %+v %q", other, failed)
	}
	refused := f.closeApp(time.Hour)
	binds, searches := f.upstreamCalls()
	alice := f.key(t, "alice.adams")
	for i, tc := range []struct{ ip, name, pw, key string }{
		{"198.51.100.2", "alice.adams", ownPW, alice},
		{"198.51.100.3", "alice.adams@test.aldap", "wrong", alice},
		{"198.51.100.4", "cn=alice.adams," + usersDN, ownPW, alice},
		{"198.51.100.5", "nobody.at.all", ownPW, ""},
	} {
		got, failed, blocked, wait := bind(tc.ip, tc.name, tc.pw)
		if got != other || failed != "" || blocked != string(upstream.ReasonRecipientClosed) {
			t.Errorf("%s: %+v failed=%q blocked=%q, want %+v", tc.name, got, failed, blocked, other)
		}
		if diff := wait - slow; diff > slow/2 || diff < -slow/2 {
			t.Errorf("%s: answered after %s, a person without access after %s", tc.name, wait, slow)
		}
		if e := f.ev.last(events.BindBlocked); e.Key != tc.key {
			t.Errorf("%s: the event is about the account %q, want %q", tc.name, e.Key, tc.key)
		}
		if *refused != i+1 {
			t.Errorf("%s: %d refusals counted, want %d", tc.name, *refused, i+1)
		}
	}
	if b, s := f.upstreamCalls(); b != binds || s != searches {
		t.Errorf("the directory saw %d binds and %d searches", b-binds, s-searches)
	}
	if n, m := g.Failures("198.51.100.2", "alice.adams"); n != 0 || m != 0 {
		t.Errorf("%d and %d failures counted", n, m)
	}
	// The application opens again: the password that was refused is right.
	f.d.o.Closed = false
	if res, _, blocked := f.bindFrom("198.51.100.2", "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("an application with a place: %v %q", res, blocked)
	}
}

// TestClosed_ClientBind: the technical login is refused too, its password is
// not looked at, and the answer waits as for one that is.
func TestClosed_ClientBind(t *testing.T) {
	t.Parallel()
	f, _ := localFixture(t)
	g, sl := localGuard(t, f)
	refused := f.closeApp(0)
	sl.take()
	res, failed, blocked := f.bindFrom("198.51.100.2", clientDN, clientPW)
	if res.Code != ldap.LDAPResultInvalidCredentials || res.Diagnostic != "" || failed != "" || blocked != string(upstream.ReasonRecipientClosed) || *refused != 1 {
		t.Errorf("%+v failed=%q blocked=%q, %d refusals", res, failed, blocked, *refused)
	}
	if wait := sl.take(); wait == 0 {
		t.Error("the answer does not wait")
	}
	if n, _ := g.Failures("198.51.100.2", ""); n != 0 {
		t.Errorf("%d failures counted", n)
	}
}

// TestClosed_UpstreamBind is TESTING.md 597 for a profile that leaves the
// password to the directory: the bind is answered as late as that of a person
// without access, whose searches take their time, and makes none of them.
func TestClosed_UpstreamBind(t *testing.T) {
	t.Parallel()
	const lookup = 3 * time.Second
	for _, name := range []string{"nobody@test.aldap", "nobody", `TEST\nobody`, "cn=nobody," + usersDN, "cn=nobody,dc=else"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, nil)
			_, sl := localGuard(t, f)
			f.d.up = slowDirectory{Searcher: f.up, clock: sl, each: lookup}
			f.d.o.RequestTime = func() time.Duration { return lookup }
			before := f.clientSearches()
			other, _, _ := f.bindFrom("198.51.100.1", name, "x")
			slow := sl.take()
			searches := f.clientSearches() - before
			refused := f.closeApp(lookup)
			before, binds := f.clientSearches(), f.userBinds()
			res, failed, blocked := f.bindFrom("198.51.100.2", name, "y") // a pair the guard has not seen
			if res.Code != other.Code || res.Diagnostic != other.Diagnostic || failed != "" || blocked != string(upstream.ReasonRecipientClosed) || *refused != 1 {
				t.Errorf("%+v failed=%q blocked=%q, %d refusals; a person without access gets %+v", res, failed, blocked, *refused, other)
			}
			if n, b := f.clientSearches()-before, f.userBinds()-binds; n != 0 || b != 0 {
				t.Errorf("the directory saw %d searches and %d binds", n, b)
			}
			if took := sl.take(); took != slow || slow < time.Duration(searches)*lookup {
				t.Errorf("answered after %s, a person without access after %s with %d searches of %s", took, slow, searches, lookup)
			}
		})
	}
}

// TestClosed_Search: with searches open to everybody nobody is found and the
// directory is not asked; the root of the server still answers.
func TestClosed_Search(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(p *config.Profile) { p.AnonymousBind = true })
	if _, es := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)"); len(es) == 0 {
		t.Fatal("an open application finds nobody: the test proves nothing")
	}
	_, none := f.search(t, "cn=nobody,"+usersDN, listener.ScopeBase, "(objectClass=*)")
	refused := f.closeApp(0)
	before := f.clientSearches()
	c := &collector{}
	for _, base := range []string{vb, usersDN, "ou=groups," + vb, "cn=alice.adams," + usersDN, "cn=nobody," + usersDN} {
		res := f.d.Search(context.Background(), testConn("198.51.100.2"), &listener.SearchRequest{Base: base, Scope: listener.ScopeSub, Filter: "(objectClass=*)"}, c)
		want := ldap.LDAPResultSuccess
		if base != vb && base != usersDN && base != "ou=groups,"+vb {
			want = ldap.LDAPResultNoSuchObject
		}
		if res.Code != want || len(c.entries) != 0 || len(none) != 0 {
			t.Errorf("%s: %+v, %d entries", base, res, len(c.entries))
		}
	}
	if *refused != 5 || f.clientSearches() != before {
		t.Errorf("%d refusals counted, the directory saw %d searches", *refused, f.clientSearches()-before)
	}
	if res, es := f.search(t, "", listener.ScopeBase, "(objectClass=*)"); res.Code != 0 || len(es) != 1 {
		t.Errorf("the root: %+v, %d entries", res, len(es))
	}
	if test := f.d.Test(context.Background(), TestRequest{Base: usersDN, Scope: listener.ScopeSub, Filter: "(objectClass=*)"}); !test.Closed || len(test.Entries) != 0 {
		t.Errorf("the check of the application: %+v", test)
	}
}
