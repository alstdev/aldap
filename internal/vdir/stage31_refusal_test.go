package vdir

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// serviceRefusal stands for the state of the upstream: the directory refuses its
// service account while on is set.
type serviceRefusal struct{ on atomic.Bool }

func (r *serviceRefusal) Refused() bool { return r.on.Load() }

func refused() *serviceRefusal {
	r := &serviceRefusal{}
	r.on.Store(true)
	return r
}

const reasonRefused = string(upstream.ReasonServiceRefused)

// TestServiceRefusal_Proxy covers the proxy part of TESTING.md 243: while
// the directory refuses the service account, a bind by any form of the
// name and a search answer unavailable with reason service_refused, the
// password never reaches the directory, and the refused binds do not
// lock the account.
func TestServiceRefusal_Proxy(t *testing.T) {
	f := newFixture(t, nil)
	r := refused()
	f.d.o.Service = r
	for range 3 { // more than the default failures of an account
		for _, name := range []string{"alice.adams@test.aldap", "ALICE.ADAMS@TEST.ALDAP", "alice.adams", `TEST\alice.adams`, "cn=alice.adams," + usersDN, aliceUp} {
			res, reason, reached := f.bindAs(t, name, "alice.adams-pass")
			if res.Code != ldap.LDAPResultUnavailable || reason != reasonRefused || reached {
				t.Fatalf("%s: %v %q reached=%v", name, res, reason, reached)
			}
		}
	}
	searches := f.dc.Calls().Searches
	if res, _ := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)"); res.Code != ldap.LDAPResultUnavailable {
		t.Errorf("search: %v", res)
	}
	if f.dc.Calls().Searches != searches {
		t.Error("the search reached the directory")
	}
	// The root DSE describes ALDAP itself; the application's own bind is
	// not a person signing in.
	if res, es := f.search(t, "", listener.ScopeBase, "(objectClass=*)"); res.Code != ldap.LDAPResultSuccess || len(es) != 1 {
		t.Errorf("root DSE: %v %d", res, len(es))
	}
	if res := f.d.Bind(context.Background(), &listener.Conn{}, clientDN, []byte(clientPW)); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("client bind: %v", res)
	}
	// Access returns with the directory: the refused binds counted
	// against nothing.
	r.on.Store(false)
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("after the refusal: %v %q", res, reason)
	}
	if res, _ := f.search(t, usersDN, listener.ScopeSub, "(sAMAccountName=alice.adams)"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("search after the refusal: %v", res)
	}
}

// TestServiceRefusal_VaultStop: with on_service_refusal = "stop" an own
// password does not open the door either; no password is checked and the
// directory is not asked (TESTING.md 243).
func TestServiceRefusal_VaultStop(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	f.d.o.Service = refused()
	binds, searches := f.upstreamCalls()
	fl.hashes()
	for _, c := range []struct{ name, pw string }{
		{"alice.adams@test.aldap", ownPW}, {"alice.adams", ownPW}, {"bob.brown", "bob.brown-pass"}, {"nobody.here", "x"},
	} {
		if res, reason, _ := f.bindAs(t, c.name, c.pw); res.Code != ldap.LDAPResultUnavailable || reason != reasonRefused {
			t.Errorf("%s: %v %q", c.name, res, reason)
		}
	}
	if res, _ := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)"); res.Code != ldap.LDAPResultUnavailable {
		t.Errorf("search: %v", res)
	}
	if b, s := f.upstreamCalls(); b != binds || s != searches {
		t.Errorf("the directory was asked: binds %d→%d, searches %d→%d", binds, b, searches, s)
	}
	if checks, dummies := fl.hashes(); checks != 0 || dummies != 0 {
		t.Errorf("passwords checked while refused: %d %d", checks, dummies)
	}
}

// TestServiceRefusal_UseCopy: with on_service_refusal = "use_copy" the
// profile works from its copy as if the directory were unreachable.
func TestServiceRefusal_UseCopy(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	f.d.o.Service = refused()
	f.d.o.UseCopy = true
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("own password from the copy: %v %q", res, reason)
	}
	if ev := f.ev.last(events.BindOK); ev == nil || ev.Data["via"] != "local" {
		t.Errorf("bind_ok: %+v", ev)
	}
	if res, es := f.search(t, usersDN, listener.ScopeSub, "(sAMAccountName=alice.adams)"); res.Code != ldap.LDAPResultSuccess || len(es) != 1 {
		t.Errorf("search from the copy: %v %d", res, len(es))
	}
}

// TestServiceRefusal_NetworkIsNotRefusal: a directory that cannot be
// reached is not a refusal; the copy keeps people signing in without any
// setting (TESTING.md 243).
func TestServiceRefusal_NetworkIsNotRefusal(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.until = time.Now().Add(time.Hour)
	f.d.o.Service = f.up
	f.dc.Stop()
	res, reason, _ := f.bindAs(t, "bob.brown", "bob.brown-pass")
	if res.Code != ldap.LDAPResultUnavailable || reason != string(upstream.ReasonUpstreamError) {
		t.Fatalf("directory password without the directory: %v %q", res, reason)
	}
	if f.up.Refused() {
		t.Fatal("an unreachable directory counts as a refusal")
	}
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("own password without the directory: %v %q", res, reason)
	}
}

// TestServiceRefusal_RealUpstream: the directory disables the service
// account; the first request that binds it learns the refusal, and every
// later bind and search answers unavailable without another bind of the
// account (TESTING.md 227, 243).
func TestServiceRefusal_RealUpstream(t *testing.T) {
	f := newFixture(t, nil)
	f.d.o.Service = f.up
	f.setAttr(t, svcDN, "userAccountControl", "514")
	res, reason, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass")
	if res.Code != ldap.LDAPResultUnavailable || reason != reasonRefused || reached {
		t.Fatalf("first bind: %v %q reached=%v", res, reason, reached)
	}
	if !f.up.Refused() {
		t.Fatal("the upstream does not report the refusal")
	}
	calls := f.dc.Calls()
	for _, name := range []string{"alice.adams", "bob.brown@test.aldap"} {
		if res, reason, _ := f.bindAs(t, name, "x"); res.Code != ldap.LDAPResultUnavailable || reason != reasonRefused {
			t.Errorf("%s: %v %q", name, res, reason)
		}
	}
	if res, _ := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)"); res.Code != ldap.LDAPResultUnavailable {
		t.Errorf("search: %v", res)
	}
	if after := f.dc.Calls(); after.Binds != calls.Binds || after.Searches != calls.Searches {
		t.Errorf("the directory was asked again: %+v → %+v", calls, after)
	}
	// The administrator enables the account and checks again.
	f.setAttr(t, svcDN, "userAccountControl", "512")
	f.up.Resume()
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("after the check: %v %q", res, reason)
	}
}
