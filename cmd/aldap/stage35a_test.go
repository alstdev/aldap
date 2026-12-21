//go:build integration

package main

// Stage 35a: the counters of an account in all applications and in the
// directory over a running daemon in vault mode (SPEC §38.1).

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
)

// stage35aTransition is [profile.app] of a transition period: an account
// without an own password signs in with its directory password.
func stage35aTransition() string {
	return "transition_until = \"" + time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339) + "\"\n"
}

// TestStage35a_TransitionDirectoryLock: four wrong directory passwords of
// the transition period lock the account in the directory; the right
// password is then refused before the directory, through LDAP and on the
// user page.
func TestStage35a_TransitionDirectoryLock(t *testing.T) {
	p := startPageWith(t, stage35aTransition(), "[ratelimit.account]\nmax_failures = 6\n")
	c := p.r.ldaps(t)
	for i := range 4 {
		if err := c.Bind("bob.brown@test.aldap", fmt.Sprintf("Wrong-Directory-Password-%d", i)); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Fatalf("wrong password %d: %v", i, err)
		}
	}
	lock := waitEvents(t, p.r, "directory lock", events.Lock, func(e events.Record) bool {
		return e.Data["key"] == "bob.brown" && e.Data["scope"] == ratelimit.ScopeDirectory
	})
	if lock.Data["failures"] != float64(4) {
		t.Errorf("directory lock after %v failures", lock.Data["failures"])
	}
	before := p.r.dc.Calls().UserBinds()
	if err := c.Bind("bob.brown@test.aldap", "bob.brown-pass"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Errorf("FINDING: an account locked in the directory signed in: %v", err)
	}
	waitEvents(t, p.r, "refused bind", events.BindBlocked, func(e events.Record) bool {
		return e.Reason == ratelimit.ReasonAccountLocked && e.Data["scope"] == ratelimit.ScopeDirectory
	})
	if status, _, _ := p.pageLogin(t, "bob.brown", "bob.brown-pass"); status != http.StatusUnauthorized {
		t.Errorf("FINDING: the user page admitted an account locked in the directory: %d", status)
	}
	if got := p.r.dc.Calls().UserBinds() - before; got != 0 {
		t.Errorf("FINDING: %d binds reached the directory while the account is locked there", got)
	}
}

// TestStage35a_PageCountsInTotal: wrong passwords on the user page count
// against the counter of all applications; its lock refuses the right
// password through LDAP without the directory.
func TestStage35a_PageCountsInTotal(t *testing.T) {
	extra := "[ratelimit.account]\nmax_failures = 6\n[ratelimit.account_total]\nmax_failures = 4\n[ratelimit.account_directory]\nmax_failures = 4\nwindow = \"1s\"\n"
	p := startPageWith(t, stage35aTransition(), extra)
	for i := range 4 {
		if status, _, _ := p.pageLogin(t, "bob.brown", fmt.Sprintf("Wrong-Directory-Password-%d", i)); status != http.StatusUnauthorized {
			t.Fatalf("wrong password %d on the page: %d", i, status)
		}
		// The directory counter forgets each failure before the next:
		// only the counter of all applications reaches its limit.
		time.Sleep(1100 * time.Millisecond)
	}
	lock := waitEvents(t, p.r, "lock in all applications", events.Lock, func(e events.Record) bool {
		return e.Data["key"] == "bob.brown" && e.Data["scope"] == ratelimit.ScopeAll
	})
	if lock.Data["failures"] != float64(4) {
		t.Errorf("lock after %v failures", lock.Data["failures"])
	}
	if got := findEvents(p.r, events.Lock, func(e events.Record) bool { return e.Data["scope"] == ratelimit.ScopeDirectory }); len(got) != 0 {
		t.Errorf("the directory counter locked too: %v", got[0].Data)
	}
	before := p.r.dc.Calls().UserBinds()
	c := p.r.ldaps(t)
	if err := c.Bind("bob.brown@test.aldap", "bob.brown-pass"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Errorf("FINDING: an account locked in all applications signed in through LDAP: %v", err)
	}
	if got := p.r.dc.Calls().UserBinds() - before; got != 0 {
		t.Errorf("FINDING: %d binds reached the directory while the account is locked everywhere", got)
	}
}
