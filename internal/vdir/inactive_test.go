package vdir

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// fakeInactive locks account keys whole (profile "") or in one profile,
// and records the keys it was asked about and the binds it was told.
type fakeInactive struct {
	mu    sync.Mutex
	locks map[string]string // key + "/" + profile → reason
	asked []string
	bound []string // key + "/" + profile
	// off: no limit is in force and nobody is locked.
	off bool
	// left are the locks under keys of an earlier scheme; unread: a lock
	// may be of anybody.
	left   map[string]string
	unread bool
}

func newFakeInactive() *fakeInactive { return &fakeInactive{locks: map[string]string{}} }

func (f *fakeInactive) lock(key, profile string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if profile == "" {
		f.locks[key+"/"] = string(upstream.ReasonAccountInactive)
		return
	}
	f.locks[key+"/"+profile] = string(upstream.ReasonAppInactive)
}

func (f *fakeInactive) Active(string) bool { return !f.off }

func (f *fakeInactive) Refusal(key, profile string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, key)
	if r := f.locks[key+"/"]; r != "" {
		return r
	}
	return f.locks[key+"/"+profile]
}

func (f *fakeInactive) LeftRefusal(key, profile string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r := f.left[key+"/"]; r != "" {
		return r
	}
	return f.left[key+"/"+profile]
}

func (f *fakeInactive) Unread(string) bool { return f.unread }

func (f *fakeInactive) Bound(key, profile string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bound = append(f.bound, key+"/"+profile)
	return nil
}

func (f *fakeInactive) take() (asked, bound []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	asked, bound = f.asked, f.bound
	f.asked, f.bound = nil, nil
	return asked, bound
}

// inactiveBind binds and returns the result, the reason of bind_blocked
// and of bind_fail it sent ("" for none) and whether the password reached
// the upstream.
func inactiveBind(t *testing.T, f *fixture, name, pw string) (listener.Result, string, string, bool) {
	t.Helper()
	before := f.userBinds()
	f.ev.mu.Lock()
	n := len(f.ev.ev)
	f.ev.mu.Unlock()
	res := f.d.Bind(context.Background(), &listener.Conn{}, name, []byte(pw))
	var rb, rf string
	f.ev.mu.Lock()
	for _, e := range f.ev.ev[n:] {
		switch e.Event {
		case events.BindBlocked:
			rb = e.Reason
		case events.BindFail:
			rf = e.Reason
		}
	}
	f.ev.mu.Unlock()
	return res, rb, rf, f.userBinds() != before
}

// TestInactive_UpstreamBind: a bind of an account locked for inactivity,
// or without access to this application, is refused before the password
// goes to the directory, with bind_blocked; another application is not
// affected; a successful bind of a person is marked, a technical login is
// not (SPEC §34, TESTING.md 288-290).
func TestInactive_UpstreamBind(t *testing.T) {
	f := accessFixture(t, false)
	in := newFakeInactive()
	f.d.o.Inactive = in
	alice := f.key(t, "alice.adams")
	app := f.d.rules.Name
	for _, tc := range []struct {
		name, profile, want string
	}{
		{"account", "", string(upstream.ReasonAccountInactive)},
		{"application", app, string(upstream.ReasonAppInactive)},
	} {
		in.locks = map[string]string{}
		in.lock(alice, tc.profile)
		res, blocked, failed, reached := inactiveBind(t, f, "alice.adams@test.aldap", "alice.adams-pass")
		if res.Code != ldap.LDAPResultInvalidCredentials || res.Diagnostic != "" || blocked != tc.want || failed != "" || reached {
			t.Fatalf("%s: %v blocked=%q failed=%q reached=%v", tc.name, res, blocked, failed, reached)
		}
		if _, bound := in.take(); bound != nil {
			t.Fatalf("%s: refused bind marked: %v", tc.name, bound)
		}
	}
	in.locks = map[string]string{}
	in.lock(alice, "another")
	if res, _, _, reached := inactiveBind(t, f, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
		t.Fatalf("locked in another application: %v", res)
	}
	if _, bound := in.take(); !slices.Equal(bound, []string{alice + "/" + app}) {
		t.Fatalf("bound %v", bound)
	}
	// A wrong password is not a bind: nothing is marked.
	if res, _, failed, _ := inactiveBind(t, f, "alice.adams", "wrong"); res.Code != ldap.LDAPResultInvalidCredentials || failed != string(upstream.ReasonInvalidPassword) {
		t.Fatalf("wrong password: %v %q", res, failed)
	}
	if res := f.d.Bind(context.Background(), &listener.Conn{}, clientDN, []byte(clientPW)); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("client bind: %v", res)
	}
	if _, bound := in.take(); bound != nil {
		t.Fatalf("marked: %v", bound)
	}
}

// TestInactive_NoCopy: without a copy every form of the name of one
// account is checked under one key, and the lock refuses it.
func TestInactive_NoCopy(t *testing.T) {
	f := newFixture(t, nil)
	f.d.o.Blocks = newFakeBlocks() // the account is resolved before the bind
	in := newFakeInactive()
	f.d.o.Inactive = in
	for _, name := range []string{"alice.adams@test.aldap", `TEST\alice.adams`, "alice.adams", "cn=alice.adams," + usersDN} {
		if res := f.d.Bind(context.Background(), &listener.Conn{}, name, []byte("alice.adams-pass")); res.Code != ldap.LDAPResultSuccess {
			t.Fatalf("%s: %v", name, res)
		}
	}
	asked, bound := in.take()
	if len(asked) != 4 || asked[0] == "" || len(slices.Compact(slices.Clone(asked))) != 1 {
		t.Fatalf("keys asked: %v", asked)
	}
	if len(bound) != 4 {
		t.Fatalf("bound: %v", bound)
	}
	in.lock(asked[0], "")
	if res, blocked, _, reached := inactiveBind(t, f, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || blocked != string(upstream.ReasonAccountInactive) || reached {
		t.Fatalf("locked: %v %q reached=%v", res, blocked, reached)
	}
}

// TestInactive_LocalBind: in an auth = "local" profile the lock is a state
// of the account: refused with the cost of an unknown name, the password
// not checked (SPEC §18.1, §34).
func TestInactive_LocalBind(t *testing.T) {
	f, fl := localFixture(t)
	in := newFakeInactive()
	f.d.o.Inactive = in
	alice := f.key(t, "alice.adams")
	fl.pw[alice] = ownPW
	fl.hashes()
	binds, searches := f.upstreamCalls()
	for _, tc := range []struct {
		name, profile, want string
	}{
		{"account", "", string(upstream.ReasonAccountInactive)},
		{"application", f.d.rules.Name, string(upstream.ReasonAppInactive)},
	} {
		in.locks = map[string]string{}
		in.lock(alice, tc.profile)
		res, blocked, failed, _ := inactiveBind(t, f, "alice.adams", ownPW)
		if res.Code != ldap.LDAPResultInvalidCredentials || res.Diagnostic != "" || blocked != tc.want || failed != "" {
			t.Fatalf("%s: %v blocked=%q failed=%q", tc.name, res, blocked, failed)
		}
		if c, d := fl.hashes(); c != 0 || d != 1 {
			t.Fatalf("%s: %d checks, %d placeholders; want 0, 1", tc.name, c, d)
		}
	}
	if b, s := f.upstreamCalls(); b != binds || s != searches {
		t.Fatal("the upstream was asked")
	}
	in.locks = map[string]string{}
	in.take()
	if res, _, _, _ := inactiveBind(t, f, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("after restore: %v", res)
	}
	if _, bound := in.take(); !slices.Equal(bound, []string{alice + "/" + f.d.rules.Name}) {
		t.Fatalf("bound %v", bound)
	}
}
