//go:build integration

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/cfgstore"
	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// inactiveEnv makes the directory of the test a generic one where asked,
// locks accounts without activity after 30 days and returns the clock of
// the store.
func inactiveEnv(t *testing.T, generic bool) *webClock {
	t.Helper()
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	if generic {
		genericEnv(t)
	}
	t.Setenv("ALDAP_VAULT_POLICY_INACTIVE_LOCK_AFTER", "720h")
	t.Setenv("ALDAP_VAULT_POLICY_INACTIVE_WARNING", "48h")
	return clk
}

func genericEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ALDAP_UPSTREAM_AD_KIND", "generic")
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(objectClass=user)")
	t.Setenv("ALDAP_PROFILE_PLAIN_FILTER", "(objectClass=user)")
}

// lockInactive lets everybody be locked for inactivity.
func lockInactive(r *running, clk *webClock) {
	v := r.d.state.vault
	v.sweepInactive()
	clk.add(800 * time.Hour)
	v.sweepInactive()
}

// moveKeys sets id_attribute and waits until the records have the new keys.
func (r *running) moveKeys(t *testing.T) *controller {
	t.Helper()
	n := strings.Count(r.logs.String(), `"event":"store_keys_migrated"`)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	r.reloadWith(t, func(s string) string { return s })
	waitFor(t, func() bool { return strings.Count(r.logs.String(), `"event":"store_keys_migrated"`) > n })
	return r.controller()
}

// TestStage38b_RecordsFollowTheAccount: when id_attribute is set, every
// record of a person moves to the new key: the lock for inactivity stays in
// force, the block, the request for data, the log of actions, the draft of
// the console and the list of a held deletion stay those of the person,
// nobody counts as gone from the directory, and no record names the former
// key (SPEC §16.1).
func TestStage38b_RecordsFollowTheAccount(t *testing.T) {
	clk := inactiveEnv(t, true)
	r, _ := startLocal(t, "", "")
	r.genericUsers(t, nil)
	r.syncCopy(t)
	v := r.d.state.vault
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	from, to := dirstate.AccountKey("", aliceDN), dirstate.IDKey("E-alice.adams")
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatal(err)
	}
	recordsOf := func(ctl *controller, key string) int {
		return len(historyOf(t, ctl, signin.Query{Keys: []string{key}, Keyed: true}))
	}
	waitFor(t, func() bool { return recordsOf(r.controller(), from) == 1 })
	if _, err := v.priv.CreateRequest(privacy.NewRequest{Key: from, Account: "alice.adams", Type: privacy.ReqCopy, Source: privacy.SourcePage, Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	if err := v.cfgs.PutDraft(cfgstore.Draft{Account: from, Name: "alice.adams", Started: clk.now(), Changed: clk.now(), Values: map[string]string{"log.level": `"info"`}}); err != nil {
		t.Fatal(err)
	}
	lockInactive(r, clk)
	if v.inactive.Refusal(from, "app") == "" {
		t.Fatal("alice is not locked for inactivity: the test proves nothing")
	}
	entries, err := v.plog.Entries(from)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no entries in the log of actions: %v", err)
	}

	ctl := r.moveKeys(t)
	v.sweepInactive()
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("an account locked for inactivity after the move: %v", err)
	}
	if v.inactive.Refusal(to, "app") == "" {
		t.Error("the lock for inactivity did not move")
	}
	if got, err := v.plog.Entries(to); err != nil || len(got) < len(entries) {
		t.Errorf("log of actions under the new key: %d entries of %d, %v", len(got), len(entries), err)
	}
	if n := recordsOf(ctl, to); n < 1 || recordsOf(ctl, from) != 0 {
		t.Errorf("sign-ins under the new key: %d, under the former one: %d", n, recordsOf(ctl, from))
	}
	if was, now := v.logins.Of(from), v.logins.Of(to); len(was) != 0 || len(now) == 0 {
		t.Errorf("names under the former key: %q, under the new one: %q", was, now)
	}
	if got, err := v.priv.AccountRequests(to); err != nil || len(got) != 1 {
		t.Errorf("requests under the new key: %+v, %v", got, err)
	}
	if d, ok, err := v.cfgs.Draft(to); err != nil || !ok || d.Account != to || d.Values["log.level"] != `"info"` {
		t.Errorf("draft under the new key: %+v, %v, %v", d, ok, err)
	}
	r.syncCopy(t)
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	for _, bucket := range []string{store.BucketAccessLost, store.BucketPlannedDeletion} {
		if keys, err := v.st.Keys(bucket); err != nil || len(keys) != 0 {
			t.Errorf("%s: %d records after the move, %v", bucket, len(keys), err)
		}
	}
	for _, b := range accountBuckets {
		if err := v.st.ForEach(b.name, func(key string, value []byte) error {
			if strings.Contains(key+string(value), from) {
				t.Errorf("%s: %q names the former key", b.name, key)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestStage38b_InactiveEveryApplication: an account locked for inactivity
// is refused by an application without a copy of the directory too,
// whatever form of its name is typed.
func TestStage38b_InactiveEveryApplication(t *testing.T) {
	t.Run("ad", func(t *testing.T) {
		clk := inactiveEnv(t, false)
		vaultMode(t)
		r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
		ctl := r.controller()
		waitFor(t, func() bool { return copySynced(ctl, "app") })
		if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err != nil {
			t.Fatalf("before the lock: %v", err)
		}
		lockInactive(r, clk)
		for _, name := range []string{"bob.brown", `TEST\bob.brown`, "bob.brown@test.aldap"} {
			if err := r.plainBind(t, name, "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	t.Run("generic", func(t *testing.T) {
		clk := inactiveEnv(t, true)
		t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
		r, _ := startLocal(t, "", "")
		r.genericUsers(t, nil)
		r.syncCopy(t)
		waitFor(t, func() bool { return !r.d.state.vault.keys.moving("ad") })
		if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err != nil {
			t.Fatalf("before the lock: %v", err)
		}
		lockInactive(r, clk)
		if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("locked for inactivity: %v", err)
		}
	})
}

// TestStage38b_BlockHoldsWhileKeysMove: a blocked account is refused at
// every moment of a move of the records: while the guard holds it, across
// the end of it, and after it (SPEC §16.1, §17.4).
func TestStage38b_BlockHoldsWhileKeysMove(t *testing.T) {
	genericEnv(t)
	// dan is in no copy: only the application without one knows them.
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(&(objectClass=user)(!(uid=dan.davis)))")
	vaultMode(t)
	r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
	r.genericUsers(t, map[string]bool{})
	r.syncCopy(t)
	v := r.d.state.vault
	for i := range 1500 { // enough blocks for their reading to take a moment
		dn := fmt.Sprintf("uid=left%d,ou=people,dc=example,dc=org", i)
		if err := v.blocks.Set(dirstate.Block{Key: dirstate.AccountKey("", dn), Account: "left", DN: dn, Upstream: "other", Reason: "left"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.blocks.Set(dirstate.Block{Key: dirstate.AccountKey("", bobDN), Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	if err := v.blocks.Set(dirstate.Block{Key: dirstate.AccountKey("", danDN), Account: "dan.davis", DN: danDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	refused := func(when string) {
		t.Helper()
		if err := r.plainBind(t, "dan.davis", "dan.davis-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("%s, an account in no copy: %v", when, err)
		}
		for name, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
			if err := bind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
				t.Errorf("%s, application %s: %v", when, name, err)
			}
		}
	}
	refused("before the change")

	// Two accounts have the attribute: the guard holds the move.
	r.genericUsers(t, map[string]bool{aliceDN: true, bobDN: true})
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	r.reloadWith(t, func(s string) string { return s })
	ctl := r.controller()
	waitFor(t, func() bool { return keyNote(t, ctl, webapi.KeyHeld) != nil })
	refused("while the guard holds the move")
	if err := r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
		t.Errorf("another account while the guard holds the move: %v", err)
	}

	// The directory is right: watch the scheme and the block to the end.
	var open time.Duration
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var since time.Time
		for {
			select {
			case <-stop:
				return
			default:
			}
			a := dirstate.Account{DN: bobDN}
			v.keys.scheme("ad").Apply(&a, func(string) []string { return []string{"E-bob.brown"} })
			if v.blocks.BlockedAccount(&a) {
				continue
			}
			if since.IsZero() {
				since = time.Now()
			}
			open = max(time.Since(since), 1)
		}
	}()
	r.genericUsers(t, nil)
	r.syncCopy(t)
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) })
	close(stop)
	<-done
	if open > 0 {
		t.Errorf("the block was not known for %s at the end of the move", open)
	}
	refused("after the move")

	// The console sees the blocks and lifts them, under either key.
	ctl = r.controller()
	if card, err := ctl.UserCard(t.Context(), "bob.brown"); err != nil || card.Block == nil || card.Block.Key != dirstate.IDKey("E-bob.brown") {
		t.Errorf("card of a blocked account: %+v, %v", card.Block, err)
	}
	if err := ctl.UserUnblock(t.Context(), "bob.brown", "admin", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err != nil {
		t.Errorf("after the block was lifted: %v", err)
	}
	if err := ctl.UserUnblock(t.Context(), "dan.davis", "admin", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r.plainBind(t, "dan.davis", "dan.davis-pass"); err != nil {
		t.Errorf("after the block left behind was lifted: %v", err)
	}
}

// TestStage38b_BlockHoldsWhileLocked: with the store locked a block kept
// under the key of id_attribute holds, and another account signs in.
func TestStage38b_BlockHoldsWhileLocked(t *testing.T) {
	genericEnv(t)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	k := newStoreKeys(t)
	k.block(t, dirstate.Block{Key: dirstate.IDKey("E-bob.brown"), Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "on leave"})
	srv := k.keyholder(t)
	srv.SetMode(khtest.Refuse)
	vaultMode(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
	r.genericUsers(t, nil)
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	if st := ctl.StoreStatus(); st.State != api.StoreLocked || st.Blocks != 1 {
		t.Fatalf("status = %+v", st)
	}
	r.syncCopy(t)
	for name, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
		if err := bind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("blocked account, application %s: %v", name, err)
		}
		if err := bind(t, "alice.adams", "alice.adams-pass"); err != nil {
			t.Errorf("another account, application %s: %v", name, err)
		}
	}
}
