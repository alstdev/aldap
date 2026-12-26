//go:build integration

package main

// A block and a lock for inactivity hold whatever happens to the keys of
// the records (SPEC §16.1, §34). The people are made up.

import (
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
)

// lockRecord is a lock for inactivity as a pass writes it.
func lockRecord() []byte {
	return []byte(`{"at":"` + time.Now().UTC().Format(time.RFC3339) + `","after_s":1}`)
}

// closedStore starts a daemon over a store that keys the records of the
// directory by employeeNumber, with bob.brown blocked or locked for
// inactivity, while the Keyholder refuses the second key half. noted: the
// store says in a record key by what it keys the records.
func closedStore(t *testing.T, attr, what string, noted bool) (*running, *khtest.Server) {
	t.Helper()
	genericEnv(t)
	if attr != "" {
		t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", attr)
	}
	k := newStoreKeys(t)
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := store.ParseHalf(k.text1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.ParseHalf(k.text2)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	key := dirstate.IDKey("E-bob.brown")
	put := func(bucket, key string, value []byte) {
		t.Helper()
		if err := st.Put(bucket, key, value); err != nil {
			t.Fatal(err)
		}
	}
	put(store.BucketSettings, keySettingPrefix+"ad", []byte(`{"attr":"employeeNumber"}`))
	if noted {
		put(store.BucketSettings, "keyattr/ad/employeeNumber", []byte("{}"))
	}
	if what == "inactivity" {
		put(store.BucketInactivity, "la/"+key, lockRecord())
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if what == "block" {
		k.block(t, dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "dismissed"})
	}
	srv := k.keyholder(t)
	srv.SetMode(khtest.Refuse)
	vaultMode(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
	r.genericUsers(t, nil)
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	r.syncCopy(t)
	return r, srv
}

// TestStage38d_LocksHoldWhileTheStoreIsLocked: a restart that changes or
// removes id_attribute while the store stays locked lets in nobody whom a
// block or a lock for inactivity keeps out, in an application with a copy
// and in one without. The others sign in: a store that has run says by
// what it keys the records. One of an earlier version does not, and then
// nobody can be told from the one locked: everybody hears that the service
// is not available until the store opens.
func TestStage38d_LocksHoldWhileTheStoreIsLocked(t *testing.T) {
	for name, tt := range map[string]struct {
		attr  string
		noted bool
	}{
		"not changed": {"employeeNumber", true}, "removed": {"", true}, "another attribute": {"uid", true},
		"an earlier version": {"uid", false},
	} {
		for _, what := range []string{"block", "inactivity"} {
			t.Run(name+"/"+what, func(t *testing.T) {
				r, srv := closedStore(t, tt.attr, what, tt.noted)
				for app, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
					want := map[string]uint16{"bob.brown": ldap.LDAPResultInvalidCredentials, "alice.adams": ldap.LDAPResultSuccess, "nobody": ldap.LDAPResultInvalidCredentials}
					if !tt.noted {
						want = map[string]uint16{"bob.brown": ldap.LDAPResultUnavailable, "alice.adams": ldap.LDAPResultUnavailable, "nobody": ldap.LDAPResultUnavailable}
					}
					for user, code := range want {
						if err := bind(t, user, user+"-pass"); ldapCode(err) != code {
							t.Errorf("application %s, %s: %v, want the code %d", app, user, err, code)
						}
					}
				}
				// Once the store opens, only the one concerned stays out.
				srv.SetMode(khtest.Release)
				if _, err := r.controller().StoreUnlock(t.Context()); err != nil {
					t.Fatal(err)
				}
				if tt.attr != "employeeNumber" {
					waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) })
				}
				eventually(t, "alice.adams signs in", func() bool { return r.plainBind(t, "alice.adams", "alice.adams-pass") == nil })
				if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Errorf("with the store open: bob.brown signs in: %v", err)
				}
				want := "keyattr/ad/" + tt.attr
				keys, err := r.d.state.vault.st.Keys(store.BucketSettings)
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, k := range keys {
					if strings.HasPrefix(k, keyAttrPrefix) {
						got = append(got, k)
					}
				}
				if len(got) != 1 || got[0] != want {
					t.Errorf("the store notes %q, want %q", got, want)
				}
			})
		}
	}
}

// TestStage38d_LocksOfAnAbsentAccountHold: dan.davis is in no copy when
// id_attribute is set and when it changes again, so the records stay under
// their former keys; only a block whose entry the directory still has moves
// with it. The block and the lock for inactivity still refuse the person;
// once a copy has the account, the lock moves to the new key and can be
// lifted (SPEC §16.1).
func TestStage38d_LocksOfAnAbsentAccountHold(t *testing.T) {
	const without = "(&(objectClass=user)(!(uid=dan.davis)))"
	for _, what := range []string{"block", "block, entry gone", "inactivity"} {
		t.Run(what, func(t *testing.T) {
			genericEnv(t)
			t.Setenv("ALDAP_PROFILE_APP_FILTER", without)
			t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "uid")
			vaultMode(t)
			r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
			r.genericUsers(t, nil)
			r.syncCopy(t)
			waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) })
			v, key := r.d.state.vault, dirstate.IDKey("dan.davis")
			if what != "inactivity" {
				dn := danDN
				if what != "block" {
					dn = "CN=Dan Davis,OU=Former,DC=test,DC=aldap"
				}
				if err := v.blocks.Set(dirstate.Block{Key: key, Account: "dan.davis", DN: dn, Upstream: "ad", Reason: "left"}); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := v.st.Put(store.BucketInactivity, "la/"+key, lockRecord()); err != nil {
					t.Fatal(err)
				}
				v.loadInactive()
			}
			refused := func(when string) {
				t.Helper()
				if err := r.plainBind(t, "dan.davis", "dan.davis-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Errorf("%s: dan.davis signs in: %v", when, err)
				}
			}
			refused("before the move")
			r.moveKeys(t)
			refused("after the move")
			want := dirstate.KeyScheme{Attr: "employeeNumber", Former: "uid", Entries: true}
			if what == "block" {
				want.Former = ""
				if list, err := v.blocks.List(); err != nil || len(list) != 1 || list[0].Key != dirstate.IDKey("E-dan.davis") {
					t.Errorf("the block after the move: %+v, %v", list, err)
				}
			}
			if got := v.keys.scheme("ad"); got != want {
				t.Errorf("the scheme %+v, want %+v", got, want)
			}
			if err := r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
				t.Errorf("alice.adams: %v", err)
			}
			if what != "inactivity" {
				return
			}
			// The account comes into a copy: an administrator lifts the lock.
			t.Setenv("ALDAP_PROFILE_APP_FILTER", "(objectClass=user)")
			r.reloadWith(t, func(s string) string { return s })
			ctl := r.controller()
			eventually(t, "the lock is lifted", func() bool {
				return ctl.InactivityRestoreAs(t.Context(), "dan.davis", "", "admin", "cli", "admin") == nil
			})
			if err := r.plainBind(t, "dan.davis", "dan.davis-pass"); err != nil {
				t.Errorf("after the access was given back: %v", err)
			}
		})
	}
}
