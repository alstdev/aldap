package main

// This file: the people of the test directory for the tests of record keys.

import (
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/identity"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

const (
	danDN   = "CN=Dan Davis,OU=Office,DC=test,DC=aldap"
	aliceDN = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
	bobDN   = "CN=Bob Brown,OU=Office,DC=test,DC=aldap"
)

// genericEnv makes the directory of the test one of kind = "generic".
func genericEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ALDAP_UPSTREAM_AD_KIND", "generic")
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(objectClass=user)")
	t.Setenv("ALDAP_PROFILE_PLAIN_FILTER", "(objectClass=user)")
}

// genericUsers gives every user of the fixture the names of a generic
// directory.
func (r *running) genericUsers(t *testing.T) {
	t.Helper()
	for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
		if strings.Contains(e.DN, "OU=Office") || strings.Contains(e.DN, "OU=Branch") {
			r.setDirAttr(t, e.DN, "uid", e.First("sAMAccountName"))
		}
	}
}

// keyOf is the record key of an entry of the directory now.
func (r *running) keyOf(t *testing.T, kind, dn string) string {
	t.Helper()
	e := r.dc.Dir.Lookup(dn)
	if e == nil {
		t.Fatalf("no entry %s", dn)
	}
	s := identity.Of(kind)
	id, ok := s.Read(e.Get(s.Attr()))
	if !ok {
		t.Fatalf("%s has no %s", dn, s.Attr())
	}
	if s == identity.GUID {
		return identity.GUIDKey(id)
	}
	return identity.UUIDKey(id)
}

// addPerson adds a copy of the entry of alice.adams under another name, with
// identifiers of its own.
func (r *running) addPerson(t *testing.T, dn, uid, number string) {
	t.Helper()
	n := &testdir.Entry{DN: dn}
	for _, a := range r.dc.Dir.Lookup(aliceDN).Clone().Attrs {
		switch strings.ToLower(a.Name) {
		case "distinguishedname", "objectguid", "memberof", "entryuuid":
		default:
			n.Add(a.Name, a.Values...)
		}
	}
	for attr, v := range map[string]string{"sAMAccountName": uid, "uid": uid, "employeeNumber": number, "userPrincipalName": uid + "@test.aldap", "mail": uid + "@test.aldap", "displayName": uid, "userPassword": uid + "-pass"} {
		n.Set(attr, v)
	}
	r.upsert(t, n)
}

func (r *running) upsert(t *testing.T, e *testdir.Entry) {
	t.Helper()
	if err := r.dc.Dir.Upsert(e); err != nil {
		t.Fatal(err)
	}
}

// remove deletes an entry of the directory.
func (r *running) remove(t *testing.T, dn string) {
	t.Helper()
	if err := r.dc.Dir.Remove(dn); err != nil {
		t.Fatal(err)
	}
}

// renameBob gives the entry of bob.brown another DN; everything else of it
// stays.
func (r *running) renameBob(t *testing.T, dn string) {
	t.Helper()
	e := &testdir.Entry{DN: dn, Attrs: r.dc.Dir.Lookup(bobDN).Clone().Attrs}
	e.Set("distinguishedName", dn)
	r.remove(t, bobDN)
	r.upsert(t, e)
}

// stopDaemon ends a daemon and closes its state.
func (r *running) stopDaemon() {
	r.d.stop()
	r.d.state.close()
}

// recordAlerts are the alerts about records of accounts.
func (r *running) recordAlerts() []api.Alert {
	var out []api.Alert
	for _, a := range r.controller().Alerts() {
		if a.Cause == api.AlertRecords {
			out = append(out, a)
		}
	}
	return out
}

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

// lockInactive lets everybody be locked for inactivity.
func lockInactive(r *running, clk *webClock) {
	v := r.d.state.vault
	v.sweepInactive()
	clk.add(800 * time.Hour)
	v.sweepInactive()
}

// lockRecord is a lock for inactivity as a pass writes it.
func lockRecord() []byte {
	return []byte(`{"at":"` + time.Now().UTC().Format(time.RFC3339) + `","after_s":1}`)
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
