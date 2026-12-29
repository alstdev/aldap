//go:build integration

package main

// Stage 35c: the lock for inactivity in the core (SPEC §34.1, §34.2):
// accounts and access to applications locked after a time without
// activity, refused before the password goes to the directory.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// stage35cRun is a vault-mode daemon whose two profiles hold copies of
// the directory, on a clock the test moves.
type stage35cRun struct {
	r   *running
	ctl *controller
	clk *webClock
}

// startStage35c starts the daemon with the keys of env and the profile
// "app" app. The copy of the profile "plain" also holds CN=Users, where
// the service account of the upstream lives.
func startStage35c(t *testing.T, env map[string]string, app string) *stage35cRun {
	t.Helper()
	return startStage35cWith(t, env, app, "")
}

// startStage35cWith is startStage35c with extra keys of the configuration.
func startStage35cWith(t *testing.T, env map[string]string, app, extra string) *stage35cRun {
	t.Helper()
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	vaultMode(t)
	for k, v := range env {
		t.Setenv(k, v)
	}
	k := newStoreKeys(t)
	plain := func(body string, _ int) string {
		return strings.Replace(body, "bases = [\"OU=Office,DC=test,DC=aldap\"]\nrdn_attr = \"sAMAccountName\"\n[profile.plain.user_bind]",
			"bases = [\"OU=Office,DC=test,DC=aldap\", \"CN=Users,DC=test,DC=aldap\"]\nrdn_attr = \"sAMAccountName\"\n"+
				"cache.mode = \"replica\"\ncache.sync_interval = \"1h\"\n[profile.plain.user_bind]", 1)
	}
	r, err := startDaemonWith(t, k.fileTOML()+extra, app, plain, nil)
	if err != nil {
		t.Fatalf("start: %v\n%s", err, r.logs.String())
	}
	ctl := r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") && copySynced(ctl, "plain") })
	return &stage35cRun{r: r, ctl: ctl, clk: clk}
}

// sweep moves the clock by d and runs a pass over the accounts. Its events
// are in the log when it returns: they are written one by one.
func (s *stage35cRun) sweep(d time.Duration) {
	s.clk.add(d)
	s.r.d.state.vault.sweepInactive()
	s.r.d.state.bus.Flush()
}

// inactiveEvents lists the locks for inactivity sent so far as
// "account" or "account@profile".
func (s *stage35cRun) inactiveEvents() []string {
	var out []string
	for _, e := range eventsOf(s.r) {
		switch e.Event {
		case events.AccountInactiveLocked:
			out = append(out, e.Account)
		case events.AppAccessInactive:
			out = append(out, e.Account+"@"+e.Profile)
		}
	}
	return out
}

// refusedInactive binds and expects a refusal for inactivity that did
// not reach the directory.
func (s *stage35cRun) refusedInactive(t *testing.T, plain bool, name, pw, reason string) {
	t.Helper()
	before := s.r.dc.Calls().UserBinds()
	bind := s.r.userBind
	if plain {
		bind = s.r.plainBind
	}
	if err := bind(t, name, pw); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Fatalf("%s (plain=%v): %v, want a refusal", name, plain, err)
	}
	if got := s.r.dc.Calls().UserBinds() - before; got != 0 {
		t.Fatalf("FINDING: the password of %s reached the directory (%d binds)", name, got)
	}
	waitEvents(t, s.r, name+" refused", events.BindBlocked, func(e events.Record) bool {
		return e.Reason == reason && strings.HasPrefix(e.Account, strings.Split(name, "@")[0])
	})
}

// TestStage35c_Off: without the keys nobody is locked and nothing is
// recorded (TESTING.md 288).
func TestStage35c_Off(t *testing.T) {
	s := startStage35c(t, nil, replicaApp)
	if err := s.r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatal(err)
	}
	s.sweep(3650 * day)
	for _, name := range []string{"alice.adams@test.aldap", "bob.brown@test.aldap"} {
		if err := s.r.userBind(t, name, strings.Split(name, "@")[0]+"-pass"); err != nil {
			t.Fatalf("%s after ten years: %v", name, err)
		}
	}
	if got := s.inactiveEvents(); got != nil {
		t.Fatalf("locks for inactivity: %v", got)
	}
	keys, err := s.r.d.state.vault.st.Keys(store.BucketInactivity)
	if err != nil || len(keys) != 0 {
		t.Fatalf("records for inactivity: %v %v", keys, err)
	}
}

// TestStage35c_Locks: the access to an application is taken away after
// its limit without a bind to it, a bind to another application does not
// keep it; the account is locked after its limit without any action, and
// "off" in an application does not lift it; the service account and the
// technical login are never locked; the counting starts at the change
// (TESTING.md 289-291, 293). The profile "app" checks own passwords (the
// user page serves its accounts), "plain" the passwords of the directory.
func TestStage35c_Locks(t *testing.T) {
	s := startStage35c(t, map[string]string{
		"ALDAP_VAULT_POLICY_INACTIVE_LOCK_AFTER": "720h",
		"ALDAP_VAULT_POLICY_APP_INACTIVE_AFTER":  "240h",
		"ALDAP_VAULT_POLICY_INACTIVE_WARNING":    "48h",
	}, localApp+"inactive_after = \"off\"\n")
	if _, err := s.r.d.findCopyAccount("svc-aldap"); err != nil {
		t.Fatalf("the service account is not in a copy: %v", err)
	}
	s.r.setOwnPassword(t, "alice.adams", aliceOwn)
	s.sweep(0)
	s.sweep(day)
	if err := s.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatal(err)
	}
	s.sweep(9*day - time.Minute)
	if got := s.inactiveEvents(); got != nil {
		t.Fatalf("locked before the limit from the change: %v", got)
	}
	s.sweep(time.Minute)
	waitFor(t, func() bool { return strings.Contains(strings.Join(s.inactiveEvents(), " "), "bob.brown@plain") })
	got := s.inactiveEvents()
	for _, want := range []string{"alice.adams@plain", "bob.brown@plain"} {
		if !strings.Contains(strings.Join(got, " "), want) {
			t.Errorf("no lock %s in %v", want, got)
		}
	}
	for _, e := range got {
		if strings.HasPrefix(e, "svc-aldap") || !strings.HasSuffix(e, "@plain") {
			t.Errorf("FINDING: lock %s", e)
		}
	}
	ev := findEvents(s.r, events.AppAccessInactive, func(e events.Record) bool { return e.Account == "alice.adams" })
	if len(ev) != 1 || ev[0].Data["after"] != "240h" {
		t.Fatalf("app_access_inactive of alice: %+v", ev)
	}
	// A bind to app did not keep the access to plain; app has no rule.
	s.refusedInactive(t, true, "alice.adams", "alice.adams-pass", "app_inactive")
	if err := s.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("app after plain was taken away: %v", err)
	}

	s.sweep(20*day - time.Minute)
	if got := findEvents(s.r, events.AccountInactiveLocked, nil); len(got) != 0 {
		t.Fatalf("an account locked before the limit from the change: %+v", got)
	}
	s.sweep(time.Minute)
	lock := waitEvents(t, s.r, "bob", events.AccountInactiveLocked, func(e events.Record) bool { return e.Account == "bob.brown" })
	if lock.Data["after"] != "720h" {
		t.Errorf("after = %v", lock.Data["after"])
	}
	if got := findEvents(s.r, events.AccountInactiveLocked, func(e events.Record) bool { return e.Account == "alice.adams" }); len(got) != 0 {
		t.Fatalf("alice locked 20 days after her bind: %+v", got)
	}
	// "off" in app does not lift the lock of the account; the user page
	// refuses it too.
	s.refusedInactive(t, false, "bob.brown@test.aldap", "bob.brown-pass", "account_inactive")
	s.refusedInactive(t, true, "bob.brown", "bob.brown-pass", "account_inactive")
	res, err := s.ctl.PortalSignIn(context.Background(), webapi.UserCredentials{Name: "bob.brown", Password: "bob.brown-pass"})
	if err != nil || res.Reason != webapi.ReasonNoAccess {
		t.Fatalf("user page of a locked account: %+v %v", res, err)
	}
	if res, err := s.ctl.PortalSignIn(context.Background(), webapi.UserCredentials{Name: "alice.adams", Password: "not-her-password"}); err != nil || res.Reason == webapi.ReasonNoAccess {
		t.Fatalf("user page of an active account: %+v %v", res, err)
	}

	// The technical login of app and the service account still work.
	s.sweep(30 * day)
	c := s.r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	if got := findEvents(s.r, events.AccountInactiveLocked, func(e events.Record) bool { return e.Account == "alice.adams" }); len(got) != 1 {
		t.Fatalf("alice 30 days after her last bind: %+v", got)
	}
	for _, e := range s.inactiveEvents() {
		if strings.HasPrefix(e, "svc-aldap") {
			t.Fatalf("FINDING: the service account was locked: %s", e)
		}
	}
	if s.r.dc.Calls().ServiceBinds == 0 {
		t.Fatal("the service account was not used")
	}
}
