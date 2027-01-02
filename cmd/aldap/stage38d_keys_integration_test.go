//go:build integration

package main

import (
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
)

// bothBinds are the applications of a test daemon: with a copy of the
// directory and without one.
func (r *running) bothBinds() map[string]func(*testing.T, string, string) error {
	return map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind}
}

// TestStage38d_LocksHoldWhileTheStoreIsLocked is TESTING.md 675: the keys of
// the records are read while the store is locked, so a block and a lock for
// inactivity keep a person out, in an application with a copy and in one
// without, and the others sign in.
func TestStage38d_LocksHoldWhileTheStoreIsLocked(t *testing.T) {
	for _, kind := range bothKinds {
		for _, what := range []string{"block", "inactivity"} {
			t.Run(kind+"/"+what, func(t *testing.T) {
				if kind == "generic" {
					genericEnv(t)
				}
				vaultMode(t)
				k := newStoreKeys(t)
				srv := k.keyholder(t)
				r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
				waitFor(t, func() bool { return !r.d.state.vault.Locked() })
				if kind == "generic" {
					r.genericUsers(t)
				}
				r.closeOut(t, what, r.keyOf(t, kind, bobDN), bobDN)
				r.stopDaemon()
				srv.SetMode(khtest.Refuse)
				r = restart(t, r)
				waitFor(t, func() bool { return r.controller().StoreStatus().Reason == "keyholder_refused" })
				if st := r.controller().StoreStatus(); what == "block" && st.Blocks != 1 {
					t.Errorf("status = %+v", st)
				}
				r.syncCopy(t)
				check := func(when string) {
					t.Helper()
					for app, bind := range r.bothBinds() {
						for user, code := range map[string]uint16{"bob.brown": ldap.LDAPResultInvalidCredentials, "alice.adams": ldap.LDAPResultSuccess, "nobody": ldap.LDAPResultInvalidCredentials} {
							if err := bind(t, user, user+"-pass"); ldapCode(err) != code {
								t.Errorf("%s, application %s, %s: %v, want the code %d", when, app, user, err, code)
							}
						}
					}
				}
				check("locked")
				srv.SetMode(khtest.Release)
				if _, err := r.controller().StoreUnlock(t.Context()); err != nil {
					t.Fatal(err)
				}
				check("with the store open")
			})
		}
	}
}

// TestStage38d_LocksOfAnAbsentAccountHold: dan.davis is in no copy. The block
// and the lock for inactivity refuse the person in an application without one;
// once a copy has the account, an administrator gives the access back.
func TestStage38d_LocksOfAnAbsentAccountHold(t *testing.T) {
	for _, what := range []string{"block", "inactivity"} {
		t.Run(what, func(t *testing.T) {
			genericEnv(t)
			t.Setenv("ALDAP_PROFILE_APP_FILTER", "(&(objectClass=user)(!(uid=dan.davis)))")
			vaultMode(t)
			r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
			r.genericUsers(t)
			r.syncCopy(t)
			key := r.keyOf(t, "generic", danDN)
			r.closeOut(t, what, key, danDN)
			if err := r.plainBind(t, "dan.davis", "dan.davis-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
				t.Errorf("dan.davis signs in: %v", err)
			}
			if err := r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
				t.Errorf("alice.adams: %v", err)
			}
			t.Setenv("ALDAP_PROFILE_APP_FILTER", "(objectClass=user)")
			r.reloadWith(t, func(s string) string { return s })
			r.syncCopy(t)
			ctl := r.controller()
			if what == "block" {
				if err := ctl.UserUnblock(t.Context(), "dan.davis", "admin", "admin"); err != nil {
					t.Fatal(err)
				}
			} else if err := ctl.InactivityRestoreAs(t.Context(), "dan.davis", "", "admin", "cli", "admin"); err != nil {
				t.Fatal(err)
			}
			if err := r.plainBind(t, "dan.davis", "dan.davis-pass"); err != nil {
				t.Errorf("after the access was given back: %v", err)
			}
		})
	}
}

// closeOut keeps the person of a key out: by a block or by a lock for
// inactivity, as the store has them.
func (r *running) closeOut(t *testing.T, what, key, dn string) {
	t.Helper()
	v := r.d.state.vault
	if what == "block" {
		name := r.dc.Dir.Lookup(dn).First("sAMAccountName")
		if err := v.blocks.Set(dirstate.Block{Key: key, Account: name, DN: dn, Upstream: "ad", Reason: "left"}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := v.st.Put(store.BucketInactivity, "la/"+key, lockRecord()); err != nil {
		t.Fatal(err)
	}
	v.loadInactive()
}
