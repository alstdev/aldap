//go:build integration

package main

import (
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// noFormer takes employeeNumber from every entry, as when the directory
// server is replaced by one that does not have the attribute.
func (r *running) noFormer(t *testing.T) {
	t.Helper()
	for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
		if strings.Contains(e.DN, "OU=Office") || strings.Contains(e.DN, "OU=Branch") {
			r.setDirAttr(t, e.DN, "employeeNumber", "")
		}
	}
}

// staysOut checks that bob.brown is refused, with a copy of the directory
// and without one, and that somebody else is not.
func (r *running) staysOut(t *testing.T, when string) {
	t.Helper()
	for app, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
		if err := bind(t, "bob.brown", "bob.brown-pass"); err == nil {
			t.Errorf("%s, application %s: bob.brown signs in", when, app)
		}
	}
	if err := r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
		t.Errorf("%s: alice.adams: %v", when, err)
	}
}

func (r *running) moves() int {
	return strings.Count(r.logs.String(), `"event":"store_keys_migrated"`)
}

// closeOut blocks bob.brown or locks him for inactivity under key.
func (r *running) closeOut(t *testing.T, what, key string) {
	t.Helper()
	v := r.d.state.vault
	if what == "block" {
		if err := v.blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := v.st.Put(store.BucketInactivity, "la/"+key, lockRecord()); err != nil {
		t.Fatal(err)
	}
	v.loadInactive()
}

// closedUnder checks that the block or lock of bob.brown is under key alone.
func (r *running) closedUnder(t *testing.T, what, key string) {
	t.Helper()
	v := r.d.state.vault
	if what == "block" {
		list, err := v.blocks.List()
		if err != nil || len(list) != 1 || list[0].Key != key {
			t.Errorf("the block: %+v, %v, want it under %s", list, err, key)
		}
		return
	}
	if keys := v.inactive.LockedKeys(); len(keys) != 1 || !keys[key] {
		t.Errorf("the lock: %v, want it under %s", keys, key)
	}
}

// openKeyed starts a daemon with an open store that keys the records by
// employeeNumber and keeps bob.brown out; the second half of its key comes
// from the Keyholder.
func openKeyed(t *testing.T, what string) (*running, *khtest.Server) {
	t.Helper()
	genericEnv(t)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	vaultMode(t)
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.genericUsers(t, nil)
	r.syncCopy(t)
	waitFor(t, func() bool { return r.moves() == 1 })
	r.closeOut(t, what, dirstate.IDKey("E-bob.brown"))
	r.staysOut(t, "before the change")
	return r, srv
}

// TestStage38f_FormerValueGone: the records are keyed by employeeNumber, and
// bob.brown is kept out by a block or a lock for inactivity. id_attribute
// changes or is removed when his entry has no employeeNumber any more. He
// stays out while the store is locked and after the records moved (SPEC
// §16.1). Not changed is the control.
func TestStage38f_FormerValueGone(t *testing.T) {
	for _, tt := range []struct{ name, attr, key string }{
		{"not changed", "employeeNumber", dirstate.IDKey("E-bob.brown")},
		{"changed", "uid", dirstate.IDKey("bob.brown")},
		{"removed", "", dirstate.AccountKey("", bobDN)},
	} {
		for _, what := range []string{"block", "inactivity"} {
			t.Run(tt.name+"/"+what, func(t *testing.T) {
				r, srv := openKeyed(t, what)
				r.d.stop()
				r.d.state.close()
				r.setDirAttr(t, bobDN, "employeeNumber", "")
				t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", tt.attr)
				srv.SetMode(khtest.Refuse)
				r = restart(t, r)
				waitFor(t, func() bool { return r.controller().StoreStatus().Reason == "keyholder_refused" })
				r.syncCopy(t)
				r.staysOut(t, "store locked")
				srv.SetMode(khtest.Release)
				if _, err := r.controller().StoreUnlock(t.Context()); err != nil {
					t.Fatal(err)
				}
				if tt.attr != "employeeNumber" {
					waitFor(t, func() bool { return r.moves() == 1 })
				}
				eventually(t, "alice.adams signs in", func() bool { return r.plainBind(t, "alice.adams", "alice.adams-pass") == nil })
				r.staysOut(t, "store open")
				r.closedUnder(t, what, tt.key)
			})
		}
	}
}

// TestStage38f_FormerAttributeGone: the attribute is gone from everybody,
// and the copy was read again before id_attribute changes; the store is open
// all the time. The block and the lock move to the present key, where they
// can be lifted.
func TestStage38f_FormerAttributeGone(t *testing.T) {
	for _, what := range []string{"block", "inactivity"} {
		for _, synced := range []bool{false, true} {
			t.Run(what, func(t *testing.T) {
				r, _ := openKeyed(t, what)
				// A password is the person's only as long as the entry says so.
				v, former := r.d.state.vault, dirstate.IDKey("E-bob.brown")
				if err := v.st.Put(store.BucketPasswords, former, []byte("{}")); err != nil {
					t.Fatal(err)
				}
				r.noFormer(t)
				if synced {
					r.syncCopy(t)
				}
				n := r.moves()
				t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "uid")
				r.reloadWith(t, func(s string) string { return s })
				waitFor(t, func() bool { return r.moves() > n })
				r.staysOut(t, "records moved")
				r.closedUnder(t, what, dirstate.IDKey("bob.brown"))
				if keys, err := v.st.Keys(store.BucketPasswords); err != nil || len(keys) != 1 || keys[0] != former {
					t.Errorf("the password: %v, %v, want it where it was", keys, err)
				}
			})
		}
	}
}

// TestStage38f_FormerKeysKnownAtOnce: a reload that changes id_attribute
// takes the former keys from the last copy before anybody is looked for by
// the new attribute.
func TestStage38f_FormerKeysKnownAtOnce(t *testing.T) {
	r, _ := openKeyed(t, "inactivity")
	keys := r.d.state.vault.keys
	next, up := *r.d.cfg, *r.d.cfg.Upstreams["ad"]
	up.IDAttribute = "uid"
	next.Upstreams = map[string]*config.Upstream{"ad": &up}
	none := func(string) bool { return false }
	keys.configure(&next, &keySource{ // nothing moves: no copy is ready
		accounts: func(string, dirstate.KeyScheme) ([]dirstate.Account, bool) { return nil, false },
		read:     none, respelled: none,
	})
	a := dirstate.Account{DN: bobDN, FormerUnknown: true}
	if keys.settle("ad", &a); a.LastKey != dirstate.IDKey("E-bob.brown") {
		t.Errorf("the former key: %q", a.LastKey)
	}
}

// TestStage38f_FormerValueGoneMoveWaits: the typo guard holds the move, since
// most people have no value of the new attribute. bob.brown stays out.
func TestStage38f_FormerValueGoneMoveWaits(t *testing.T) {
	for _, what := range []string{"block", "inactivity"} {
		t.Run(what, func(t *testing.T) {
			r, _ := openKeyed(t, what)
			r.setDirAttr(t, bobDN, "employeeNumber", "")
			for _, dn := range []string{bobDN, aliceDN} {
				r.setDirAttr(t, dn, "roomNumber", "R-"+dn)
			}
			t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "roomNumber")
			r.reloadWith(t, func(s string) string { return s })
			ctl := r.controller()
			waitFor(t, func() bool { return keyNote(t, ctl, webapi.KeyHeld) != nil })
			r.staysOut(t, "the move held")
		})
	}
}

// TestStage38f_LocksLeftAlert: nobody can tell whose a lock is that stayed
// under a former key: the administrator gets the number of such locks, and
// nobody else is refused for them.
func TestStage38f_LocksLeftAlert(t *testing.T) {
	r, _ := openKeyed(t, "inactivity")
	r.remove(t, bobDN)
	n := r.moves()
	r.noFormer(t)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "uid")
	r.reloadWith(t, func(s string) string { return s })
	waitFor(t, func() bool { return r.moves() > n })
	eventually(t, "alice.adams signs in", func() bool { return r.plainBind(t, "alice.adams", "alice.adams-pass") == nil })
	told := r.recordAlerts()
	if len(told) != 1 || told[0].Reason != api.RecordsLocksLeft || told[0].Accounts != 1 || told[0].Object != "ad" || told[0].Since.IsZero() {
		t.Errorf("alerts: %+v", told)
	}
}
