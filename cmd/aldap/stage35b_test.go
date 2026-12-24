//go:build integration

package main

// Stage 35b: the address counter of one application, the directory
// counter against the lockout policy of the directory and the locks on
// the user page (SPEC §38.1–§38.3).

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
	"aldap/internal/testdir"
	"aldap/internal/webapi"
)

// stage35bConfig: short delays, no constant-time refusal and the budgets
// of the address, of the account in one application and of the directory.
func stage35bConfig(ip, account, directory int) string {
	return fmt.Sprintf(`
[ratelimit]
constant_time_bind_fail = false
[ratelimit.ip]
max_failures = %d
window = "5m"
lock_duration = "1m"
[ratelimit.account]
max_failures = %d
window = "5m"
lock_duration = "1m"
[ratelimit.account_directory]
max_failures = %d
[ratelimit.delay]
base = "1ms"
max = "4ms"
`, ip, account, directory)
}

// TestStage35b_DirectoryBeforeLockout: wrong directory passwords spread
// over two profiles with auth = "upstream" lock the account in both
// after account_directory.max_failures (4), before the lockout threshold
// of the directory (5) is reached; later attempts do not reach the
// directory (TESTING.md 346).
func TestStage35b_DirectoryBeforeLockout(t *testing.T) {
	r := startDaemonApp(t, stage35bConfig(50, 3, 4), "", testdir.WithLockout(5, 30*time.Minute))
	a := r.ldaps(t)
	b := r.plain(t)
	if err := b.StartTLS(r.tlsConfig(t)); err != nil {
		t.Fatalf("StartTLS on the plain profile: %v", err)
	}
	for i := range 2 {
		_ = a.Bind("bob.brown@test.aldap", fmt.Sprintf("Wrong-A-%d", i))
		_ = b.Bind(`TEST\bob.brown`, fmt.Sprintf("Wrong-B-%d", i))
	}
	lock := waitEvents(t, r, "directory lock", events.Lock, func(e events.Record) bool {
		return e.Data["target"] == "account" && e.Data["key"] == "bob.brown" && e.Data["scope"] == ratelimit.ScopeDirectory
	})
	if lock.Data["failures"] != float64(4) {
		t.Errorf("directory lock after %v failures", lock.Data["failures"])
	}
	if got := findEvents(r, events.Lock, func(e events.Record) bool { return e.Data["scope"] == ratelimit.ScopeApp }); len(got) != 0 {
		t.Errorf("an application counter locked too: %v", got[0].Data)
	}
	before := r.dc.Calls().UserBinds()
	for _, c := range []*ldap.Conn{a, b} {
		if err := c.Bind("bob.brown@test.aldap", "Wrong-Again"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Errorf("a wrong password of a locked account: %v", err)
		}
		if err := c.Bind("bob.brown@test.aldap", "bob.brown-pass"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Errorf("FINDING: an account locked in the directory signed in: %v", err)
		}
	}
	if got := r.dc.Calls().UserBinds() - before; got != 0 {
		t.Errorf("FINDING: %d binds reached the directory while the account is locked there", got)
	}
	n, locked := r.dc.BadPasswords(bobDN)
	if n != 4 || locked {
		t.Errorf("FINDING: the directory counted %d wrong passwords (locked out: %v), want 4 and no lockout", n, locked)
	}
}

// TestStage35b_AddressPerApplication: wrong passwords of one account do
// not lock the address; ip.max_failures different accounts lock it in
// that application only (TESTING.md 347).
func TestStage35b_AddressPerApplication(t *testing.T) {
	r := startDaemon(t, stage35bConfig(3, 8, 8))
	a := r.ldaps(t)
	b := r.plain(t)
	if err := b.StartTLS(r.tlsConfig(t)); err != nil {
		t.Fatalf("StartTLS on the plain profile: %v", err)
	}
	for i := range 5 {
		_ = a.Bind("bob.brown@test.aldap", fmt.Sprintf("Wrong-%d", i))
	}
	if err := a.Bind("alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatalf("FINDING: wrong passwords of one account locked the address: %v", err)
	}
	if got := findEvents(r, events.Lock, func(e events.Record) bool { return e.Data["target"] == "ip" }); len(got) != 0 {
		t.Fatalf("FINDING: wrong passwords of one account locked the address: %v", got[0].Data)
	}
	_ = a.Bind("x1@test.aldap", "p")
	_ = a.Bind("x2@test.aldap", "p")
	lock := waitEvents(t, r, "address lock in one application", events.Lock, func(e events.Record) bool {
		return e.Data["target"] == "ip" && e.Data["key"] == "127.0.0.1"
	})
	if lock.Data["scope"] != ratelimit.ScopeApp || lock.Data["profile"] != "app" || lock.Data["failures"] != float64(3) {
		t.Errorf("address lock: %v", lock.Data)
	}
	if err := a.Bind("alice.adams@test.aldap", "alice.adams-pass"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Errorf("FINDING: a locked address signed in to its application: %v", err)
	}
	if err := b.Bind("alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Errorf("an address locked in one application is refused in the other: %v", err)
	}
}

// TestStage35b_PageShowsLocks: the user page lists the lock of the
// account in an application, where and until when; the person still
// signs in to the page (TESTING.md 348).
func TestStage35b_PageShowsLocks(t *testing.T) {
	p := startPageWith(t, stage35aTransition(), "")
	c := p.r.ldaps(t)
	for i := range 3 {
		if err := c.Bind("bob.brown@test.aldap", fmt.Sprintf("Wrong-Directory-Password-%d", i)); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Fatalf("wrong password %d: %v", i, err)
		}
	}
	lock := waitEvents(t, p.r, "lock in the application", events.Lock, func(e events.Record) bool {
		return e.Data["key"] == "bob.brown" && e.Data["scope"] == ratelimit.ScopeApp
	})
	// The directory password opens the page to set the own password,
	// which then opens the account screen.
	first := p.pageSignIn(t, "bob.brown", "bob.brown-pass")
	status, body := p.page(t, http.MethodPost, "password/set", first, webapi.SetPasswordRequest{Current: "bob.brown-pass", Password: bobOwn}, nil)
	want(t, "password/set", status, body, http.StatusNoContent, "")
	l := p.pageSignIn(t, "bob.brown", bobOwn)
	var acct webapi.PortalAccount
	status, body = p.page(t, http.MethodGet, "account", l, nil, &acct)
	want(t, "account", status, body, http.StatusOK, "")
	if len(acct.Locks) != 1 {
		t.Fatalf("locks on the page: %+v", acct.Locks)
	}
	got := acct.Locks[0]
	until, err := time.Parse(time.RFC3339Nano, fmt.Sprint(lock.Data["until"]))
	if err != nil {
		t.Fatal(err)
	}
	if d := got.Until.Sub(until); got.Scope != webapi.ScopeApp || got.Profile != "app" || got.Title == "" || d < -time.Second || d > time.Second {
		t.Errorf("the lock on the page: %+v, want app until %s", got, until)
	}
	for _, leak := range []string{"127.0.0.1", "failures"} {
		if strings.Contains(body, leak) {
			t.Errorf("FINDING: the account screen shows %q: %s", leak, body)
		}
	}
}
