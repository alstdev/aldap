package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// Own passwords of the key tests.
const (
	carolOwn = "S3CR3T-own-Passw0rd-c74"
	danDN    = "CN=Dan Davis,OU=Office,DC=test,DC=aldap"
	aliceDN  = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
	bobDN    = "CN=Bob Brown,OU=Office,DC=test,DC=aldap"
)

// genericUsers gives every user of the fixture the names of a generic
// directory (uid) and, except for the DNs in noID, a value of
// employeeNumber; only alone[dn] when alone is not nil.
func (r *running) genericUsers(t *testing.T, alone map[string]bool, noID ...string) {
	t.Helper()
	skip := map[string]bool{}
	for _, dn := range noID {
		skip[strings.ToLower(dn)] = true
	}
	for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
		dn := e.DN
		if !strings.Contains(dn, "OU=Office") && !strings.Contains(dn, "OU=Branch") {
			continue
		}
		sam := e.First("sAMAccountName")
		r.setDirAttr(t, dn, "uid", sam)
		if !skip[strings.ToLower(dn)] && (alone == nil || alone[dn]) {
			r.setDirAttr(t, dn, "employeeNumber", "E-"+sam)
		}
	}
}

// keyNote returns the note of the Overview in a state (nil: none).
func keyNote(t *testing.T, ctl *controller, state string) *webapi.KeyNote {
	t.Helper()
	ov, err := ctl.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i := range ov.Keys {
		if ov.Keys[i].State == state {
			return &ov.Keys[i]
		}
	}
	return nil
}

// hasKey reports whether a bucket of the store holds a record key.
func hasKey(t *testing.T, st *store.Store, bucket, key string) bool {
	t.Helper()
	keys, err := st.Keys(bucket)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

// TestStage25f_IDAttributeMove is TESTING.md 156 and 157 in the daemon:
// records of a generic directory move from DN keys to the keys of
// id_attribute in one transaction once the copy is read with the new
// scheme; until then the accounts are unavailable, also across a
// restart; the typo guard keeps the records; a record without an
// account stays and the Overview says so; the reverse change moves them
// back.
func TestStage25f_IDAttributeMove(t *testing.T) {
	t.Setenv("ALDAP_UPSTREAM_AD_KIND", "generic")
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(objectClass=user)")
	t.Setenv("ALDAP_PROFILE_PLAIN_FILTER", "(objectClass=user)")
	r, ctl := startLocal(t, "", "")
	ctx := context.Background()
	st := r.d.state.vault.st
	r.genericUsers(t, map[string]bool{}) // uid only
	r.syncCopy(t)

	// Without id_attribute the records are keyed by DN, and a generic
	// directory with a store is warned about.
	ov, err := ctl.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	warned := false
	for _, w := range ov.Warnings {
		warned = warned || w.Key == "upstream.ad.id_attribute"
	}
	if !warned {
		t.Fatalf("no warning about id_attribute: %+v", ov.Warnings)
	}
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.setOwnPassword(t, "dan.davis", danOwn)
	if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: "bob.brown", Reason: "left"}, "admin", api.BlockSourceCLI, "admin"); err != nil {
		t.Fatal(err)
	}
	link, err := ctl.UserLinkAs(ctx, "carol.clark", "admin", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	aliceDNKey := dirstate.AccountKey("", aliceDN)
	if !hasKey(t, st, store.BucketPasswords, aliceDNKey) {
		t.Fatal("own password not under the DN key")
	}

	// A typo: two accounts of the copy have the attribute. The records
	// stay, the accounts wait, the Overview names the cause.
	r.genericUsers(t, map[string]bool{aliceDN: true, bobDN: true})
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	r.reloadWith(t, func(s string) string { return s })
	ctl = r.controller()
	waitFor(t, func() bool { return keyNote(t, ctl, webapi.KeyHeld) != nil })
	held := keyNote(t, ctl, webapi.KeyHeld)
	if held.Upstream != "ad" || held.Attribute != "employeeNumber" || held.Total < 20 || held.Count != held.Total-2 {
		t.Fatalf("held note: %+v", held)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultUnavailable {
		t.Fatalf("bind while the records wait: %v", err)
	}
	r.wantEvent(t, "bind_fail", "keys_moving")
	if _, err := ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "alice.adams", Password: aliceOwn}); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("user page while the records wait: %v", err)
	}
	if _, err := ctl.UserLinkAs(ctx, "alice.adams", "admin", config.RoleAdmin); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("link while the records wait: %v", err)
	}
	if !hasKey(t, st, store.BucketPasswords, aliceDNKey) {
		t.Fatal("the guard moved the own password")
	}

	// A restart in the middle loses nothing and still waits.
	r.d.stop()
	r.d.state.close()
	r = restart(t, r)
	ctl = r.controller()
	st = r.d.state.vault.st
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultUnavailable {
		t.Fatalf("bind after a restart while the records wait: %v", err)
	}

	// The directory is fixed except for one account: the next sync moves
	// the records of the others in one transaction.
	r.genericUsers(t, nil, danDN)
	r.syncCopy(t)
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) })
	var moved map[string]any
	for _, e := range storeEvents(t, r.logs.String()) {
		if e["event"] == "store_keys_migrated" {
			moved = e
		}
	}
	data, _ := moved["data"].(map[string]any)
	if moved == nil || moved["upstream"] != "ad" || data["moved"] != float64(3) || data["left"] != float64(1) {
		t.Fatalf("store_keys_migrated: %v", moved)
	}
	aliceIDKey := dirstate.IDKey("E-alice.adams")
	if hasKey(t, st, store.BucketPasswords, aliceDNKey) || !hasKey(t, st, store.BucketPasswords, aliceIDKey) {
		t.Fatal("own password not moved to the key of id_attribute")
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password after the move: %v", err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("blocked account after the move: %v", err)
	}
	r.wantEvent(t, "bind_fail", "blocked_local")
	carol := r.ownAccount(t, "carol.clark")
	if err := r.d.state.vault.pw.SetPasswordByLink(ctx, &carol, link.Code, []byte(carolOwn)); err != nil {
		t.Fatalf("moved link: %v", err)
	}
	// dan has no value of the attribute: unknown here, his record stays
	// and is counted.
	if err := r.userBind(t, "dan.davis@test.aldap", danOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("account without the attribute: %v", err)
	}
	if n := keyNote(t, ctl, webapi.KeyLeft); n == nil || n.Count != 1 {
		t.Fatalf("left note: %+v", n)
	}
	if n := keyNote(t, ctl, webapi.KeyNoKey); n == nil || n.Count != 1 {
		t.Fatalf("no-key note: %+v", n)
	}
	if keyNote(t, ctl, webapi.KeyHeld) != nil || keyNote(t, ctl, webapi.KeyMoving) != nil {
		t.Fatal("a move note after the move")
	}

	// The reverse change moves the records back to DN keys.
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "")
	n := strings.Count(r.logs.String(), `"event":"store_keys_migrated"`)
	r.reloadWith(t, func(s string) string { return s })
	ctl = r.controller()
	waitFor(t, func() bool { return strings.Count(r.logs.String(), `"event":"store_keys_migrated"`) > n })
	if !hasKey(t, st, store.BucketPasswords, aliceDNKey) || hasKey(t, st, store.BucketPasswords, aliceIDKey) {
		t.Fatal("own password not moved back to the DN key")
	}
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password after the reverse move: %v", err)
	}
}
