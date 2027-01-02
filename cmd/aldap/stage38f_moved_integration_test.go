//go:build integration

package main

import (
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/keyholder/khtest"
)

const (
	bobMarried = "CN=Bob Brown-Reed,OU=Office,DC=test,DC=aldap"
	bobMoved   = "CN=Bob Brown,OU=Branch,DC=test,DC=aldap"
)

// namedStore starts a daemon over a generic directory, with a store whose
// second key half a Keyholder has.
func namedStore(t *testing.T, mode string) (*running, *khtest.Server) {
	t.Helper()
	genericEnv(t)
	if mode == "vault" {
		vaultMode(t)
	}
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.genericUsers(t)
	r.syncCopy(t)
	return r, srv
}

// TestStage38f_BlockFollowsTheEntry: the directory renames the entry of a
// person kept out, or moves it to another place. The block and the lock for
// inactivity hold at once, also while the store is locked, and are lifted
// like any other (SPEC §50.2, rule 1).
func TestStage38f_BlockFollowsTheEntry(t *testing.T) {
	// One of the places is outside the bases of the application without a copy.
	t.Setenv("ALDAP_PROFILE_PLAIN_USER_BIND_REQUIRE_MEMBERSHIP", "false")
	for _, tt := range []struct{ mode, what, dn string }{
		{"proxy", "block", bobMarried}, {"proxy", "block", bobMoved},
		{"vault", "block", bobMarried}, {"vault", "block", bobMoved},
		{"vault", "inactivity", bobMarried}, {"vault", "inactivity", bobMoved},
	} {
		t.Run(tt.mode+"/"+tt.what+"/"+tt.dn, func(t *testing.T) {
			r, srv := namedStore(t, tt.mode)
			key := r.keyOf(t, "generic", bobDN)
			r.closeOut(t, tt.what, key, bobDN)
			r.staysOut(t, "before the change")
			r.renameBob(t, tt.dn)
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Error("before a sync: bob.brown signs in")
			}

			// The locked store tells it by the keys of its records alone.
			r.stopDaemon()
			srv.SetMode(khtest.Refuse)
			r = restart(t, r)
			waitFor(t, func() bool { return r.controller().StoreStatus().Reason == "keyholder_refused" })
			r.syncCopy(t)
			r.staysOut(t, "store locked")
			srv.SetMode(khtest.Release)
			if _, err := r.controller().StoreUnlock(t.Context()); err != nil {
				t.Fatal(err)
			}
			r.syncCopy(t)
			r.staysOut(t, "after a sync")
			if len(r.recordAlerts()) != 0 {
				t.Errorf("alerts: %+v", r.recordAlerts())
			}

			ctl := r.controller()
			if tt.what == "block" {
				if list, err := ctl.Blocks(); err != nil || len(list) != 1 || list[0].Reason != "left" || list[0].Account != "bob.brown" {
					t.Errorf("the list of blocks: %+v, %v", list, err)
				}
				if err := ctl.UserUnblock(t.Context(), "bob.brown", "admin", "admin"); err != nil {
					t.Fatal(err)
				}
			} else if _, err := r.d.state.vault.inactive.Restore(key, ""); err != nil {
				t.Fatal(err)
			}
			for app, bind := range r.bothBinds() {
				if err := bind(t, "bob.brown", "bob.brown-pass"); err != nil {
					t.Errorf("application %s, lifted: %v", app, err)
				}
			}
		})
	}
}

// staysOut checks that bob.brown signs in to neither application and that
// somebody else does.
func (r *running) staysOut(t *testing.T, when string) {
	t.Helper()
	for app, bind := range r.bothBinds() {
		if err := bind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("%s, application %s: bob.brown: %v", when, app, err)
		}
		if err := bind(t, "alice.adams", "alice.adams-pass"); err != nil {
			t.Errorf("%s, application %s: alice.adams: %v", when, app, err)
		}
	}
}

// TestStage38f_FormerDNGivenAgain: another person gets the DN of a blocked one
// whose entry moved. The directory has both, so the other one signs in at once
// and waits for nothing, and the blocked one stays out (SPEC §50.3).
func TestStage38f_FormerDNGivenAgain(t *testing.T) {
	for _, first := range []string{"a sign-in", "a sync"} {
		t.Run(first+" comes first", func(t *testing.T) {
			r, _ := namedStore(t, "proxy")
			key := r.keyOf(t, "generic", bobDN)
			r.closeOut(t, "block", key, bobDN)
			r.renameBob(t, bobMoved)
			r.addPerson(t, bobDN, "new.brown", "E-9001")
			r.setDirAttr(t, bobDN, "entryUUID", "0a1b2c3d-0000-4000-8000-000000009001")
			if first == "a sync" {
				r.syncCopy(t)
				r.staysOut(t, "after a sync")
			}
			if err := r.plainBind(t, "new.brown", "new.brown-pass"); err != nil {
				t.Errorf("new.brown: %v", err)
			}
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Error("bob.brown signs in")
			}
			r.syncCopy(t)
			r.staysOut(t, "after a sync")
			for app, bind := range r.bothBinds() {
				if err := bind(t, "new.brown", "new.brown-pass"); err != nil {
					t.Errorf("new.brown, application %s, after a sync: %v", app, err)
				}
			}
			if r.d.state.vault.names.holds.Any() {
				t.Errorf("somebody waits: %+v", r.d.state.vault.names.holds.List())
			}
		})
	}
}

// TestStage38f_LockedByAPass: an account the pass locked for inactivity stays
// out under another name.
func TestStage38f_LockedByAPass(t *testing.T) {
	clk := inactiveEnv(t, true)
	r, _ := namedStore(t, "vault")
	lockInactive(r, clk)
	if r.d.state.vault.inactive.Refusal(r.keyOf(t, "generic", bobDN), "app") == "" {
		t.Fatal("bob.brown is not locked for inactivity: the test proves nothing")
	}
	r.renameBob(t, bobMarried)
	r.syncCopy(t)
	for app, bind := range r.bothBinds() {
		if err := bind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("application %s: %v", app, err)
		}
	}
}
