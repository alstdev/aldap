//go:build integration

package main

// Whose the records under a key are when the directories change in the same
// step as the update from a version that noted their names only, or while the
// core could not note anything (SPEC §16.1). The people are made up.

import (
	"os"
	"strings"
	"testing"

	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

// sameDN are two directories where the person of the second one has the
// login and the DN of bob.brown of the first one, and not his record key.
func sameDN(t *testing.T) *twoDirs {
	t.Helper()
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	for _, a := range []string{"uid", "sAMAccountName"} {
		d.two.setDirAttr(t, bobDN, a, "bob.brown")
	}
	d.syncProfile(t, "plain")
	if d.opens(t, "bob.brown") {
		t.Fatal("before: the password of the first opens the second")
	}
	return d
}

// firstAsCorp gives the first directory the name corp.
func firstAsCorp(t *testing.T) func(string) string {
	t.Helper()
	t.Setenv("ALDAP_UPSTREAM_CORP_KIND", "generic")
	t.Setenv("ALDAP_UPSTREAM_CORP_ID_ATTRIBUTE", "employeeNumber")
	unsetenv(t, "ALDAP_UPSTREAM_AD_KIND", "ALDAP_UPSTREAM_AD_ID_ATTRIBUTE")
	return strings.NewReplacer("[upstream.ad]", "[upstream.corp]", "[upstream.ad.", "[upstream.corp.", `upstream = "ad"`, `upstream = "corp"`).Replace
}

// TestSharedKey_SameDNWithUpdate (N127): the directory of the owner is taken
// out, the other one gets its name, and the core is updated, all in one step.
// The person there has the login and the DN of the owner, and gets the key.
func TestSharedKey_SameDNWithUpdate(t *testing.T) {
	for _, c := range []struct {
		name   string
		former *formerNotes
	}{
		{"this version", nil},
		{"0.118.0", &formerNotes{}},
		{"0.118.0, no note names the other one", &formerNotes{only: "ad"}},
		{"0.119.2", &formerNotes{beside: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := sameDN(t)
			if c.former != nil {
				d.asBefore(t, *c.former)
			}
			first, second := withoutFirst(t), secondAs(t, "ad")
			d.changed(t, func(s string) string { return second(first(s)) })
			d.two.setDirAttr(t, bobDN, "employeeNumber", bobKeyValue)
			d.syncProfile(t, "plain")
			d.refused(t)
		})
	}
}

// TestSharedKey_OthersNotNoted (N127): the same step, when no note of the
// former version names the other directory.
func TestSharedKey_OthersNotNoted(t *testing.T) {
	for _, beside := range []bool{false, true} {
		t.Run(map[bool]string{false: "0.118.0", true: "0.119.2"}[beside], func(t *testing.T) {
			d := oneLogin(t, false)
			d.asBefore(t, formerNotes{beside: beside, only: "ad"})
			first, second := withoutFirst(t), secondAs(t, "ad")
			d.changed(t, func(s string) string { return second(first(s)) })
			d.number(t, bobKeyValue)
			d.refused(t)
		})
	}
}

// settled waits for the records to lie under the present keys: they are moved
// in the background after a sync.
func (r *running) settled(t *testing.T) {
	t.Helper()
	waitFor(t, func() bool {
		for name := range r.d.cfg.Upstreams {
			if r.d.state.vault.keys.moving(name) {
				return false
			}
		}
		return true
	})
}

// keeps checks that bob.brown of the first directory has the own password,
// and that nothing was told about the records.
func (r *running) keeps(t *testing.T) {
	t.Helper()
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	r.syncCopy(t)
	r.syncCopy(t)
	r.settled(t)
	if err := r.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("bob.brown lost the own password: %v", err)
	}
	if told := r.recordAlerts(); len(told) != 0 {
		t.Errorf("alerts: %+v", told)
	}
}

// TestSharedKey_RenamedWithUpdate: the directory of the owner gets another
// name in the same step as the update. The records stay with their person,
// also when another setting of the application changes in that step.
func TestSharedKey_RenamedWithUpdate(t *testing.T) {
	for _, c := range []struct {
		name         string
		former       formerNotes
		other, moved bool // another setting; another DN since the note
	}{
		{"0.118.0", formerNotes{}, false, true},
		{"0.119.2", formerNotes{beside: true}, false, true},
		{"0.118.0, another setting too", formerNotes{}, true, false},
		{"0.119.2, another setting too", formerNotes{beside: true}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := oneLogin(t, false)
			if c.moved {
				c.former.dn = bobMoved
			}
			d.asBefore(t, c.former)
			corp := firstAsCorp(t)
			d.changed(t, func(s string) string {
				if c.other {
					s = strings.ReplaceAll(s, `sync_interval = "1h"`, `sync_interval = "2h"`)
				}
				return corp(s)
			})
			d.keeps(t)
			if d.number(t, bobKeyValue); d.opens(t, "bob.brown") {
				t.Error("the password of bob.brown opens the application of the other directory")
			}
		})
	}
}

// TestSharedKey_RenamedAfterUpdate: the core is updated without any other
// change, and the directory gets another name at the start after that. The
// first start noted which directory the notes are of.
func TestSharedKey_RenamedAfterUpdate(t *testing.T) {
	for _, c := range []struct {
		name  string
		notes formerNotes
	}{
		{"0.118.0", formerNotes{}},
		{"0.118.0, no note names the other one", formerNotes{only: "ad"}},
		{"0.119.2", formerNotes{beside: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := oneLogin(t, false)
			d.asBefore(t, c.notes)
			d.changed(t, func(s string) string { return s })
			d.keeps(t)
			d.changed(t, firstAsCorp(t))
			d.keeps(t)
		})
	}
}

// TestSharedKey_OneRenamedWithUpdate: the same with one directory only.
func TestSharedKey_OneRenamedWithUpdate(t *testing.T) {
	genericEnv(t)
	vaultMode(t)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	r := startDaemonApp(t, newStoreKeys(t).fileTOML(), "auth = \"local\"\n"+replicaApp)
	r.genericUsers(t, nil)
	r.syncCopy(t)
	waitFor(t, func() bool { return !r.d.state.vault.keys.moving("ad") })
	r.setOwnPassword(t, "bob.brown", bobsOwn)
	r.syncCopy(t)
	r.keeps(t)
	r.asBefore(t, formerNotes{})
	corp := firstAsCorp(t)
	r.stopDaemon()
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte(corp(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	restart(t, r).keeps(t)
}

// thirdAsFirst puts a new directory with people of its own into the
// configuration under the name of the first one; the person there has the
// login, the DN and the record key of bob.brown.
func (d *twoDirs) thirdAsFirst(t *testing.T) {
	t.Helper()
	d.two = &running{dc: testdir.StartFixture(t)}
	d.peopleOfTwo(t)
	for _, a := range []string{"uid", "sAMAccountName"} {
		d.two.setDirAttr(t, bobDN, a, "bob.brown")
	}
	d.two.setDirAttr(t, bobDN, "employeeNumber", bobKeyValue)
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", "ad")
	d.changed(t, func(s string) string {
		up := secondUpstream(d.two.dc.URL())
		i, j := strings.Index(up, "[upstream.two]"), strings.Index(up, "[profile.plain.cache]")
		return s + strings.ReplaceAll(up[i:j], "[upstream.two]", "[upstream.ad]")
	})
}

// TestSharedKey_LockedBetween (N127): the core runs without the first
// directory while the store is locked, so it can note nothing. The
// directory that gets its name after that is another one.
func TestSharedKey_LockedBetween(t *testing.T) {
	twoDirsEnv(t)
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	two := &running{dc: testdir.StartFixture(t)}
	d := &twoDirs{running: startDaemonApp(t, k.keyholderTOML(srv, "2s")+secondUpstream(two.dc.URL()), "auth = \"local\"\n"+replicaApp), two: two}
	waitFor(t, func() bool { return !d.d.state.vault.Locked() })
	d.people(t)
	d.sync(t)
	d.moved(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.login(t, "bob.brown")
	d.syncProfile(t, "plain")
	srv.SetMode(khtest.Refuse)
	d.changed(t, withoutFirst(t))
	if !d.d.state.vault.Locked() {
		t.Fatal("the store is not locked")
	}
	d.stopDaemon()
	srv.SetMode(khtest.Release)
	d.thirdAsFirst(t)
	waitFor(t, func() bool { return !d.d.state.vault.Locked() })
	d.syncProfile(t, "plain")
	d.refused(t)
}

// TestSharedKey_NewServerAfterLocked: the core runs with the directory while
// the store is locked, and then the directory gets another server under the
// same name: it is the same one, and its people keep their records.
func TestSharedKey_NewServerAfterLocked(t *testing.T) {
	genericEnv(t)
	vaultMode(t)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), "auth = \"local\"\n"+replicaApp)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.genericUsers(t, nil)
	r.syncCopy(t)
	waitFor(t, func() bool { return !r.d.state.vault.keys.moving("ad") })
	r.setOwnPassword(t, "bob.brown", bobsOwn)
	r.keeps(t)
	srv.SetMode(khtest.Refuse)
	r.stopDaemon()
	r = restart(t, r)
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	if !r.d.state.vault.Locked() {
		t.Fatal("the store is not locked")
	}
	r.stopDaemon()
	srv.SetMode(khtest.Release)
	was := r.dc.URL()
	r.dc = testdir.StartFixture(t)
	r.genericUsers(t, nil)
	dn := strings.Replace(bobDN, "OU=Office", "OU=Branch", 1) // the entry moved too
	e := &testdir.Entry{DN: dn, Attrs: r.dc.Dir.Lookup(bobDN).Clone().Attrs}
	for _, a := range []string{"uid", "sAMAccountName", "userPrincipalName", "employeeNumber"} {
		r.setDirAttr(t, bobDN, a, "nobody")
	}
	r.upsert(t, e)
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte(strings.ReplaceAll(string(b), was, r.dc.URL())), 0o600); err != nil {
		t.Fatal(err)
	}
	r = restart(t, r)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.keeps(t)
	waitFor(t, func() bool {
		marks, err := r.d.state.vault.st.Marks(dirsMark)
		return err == nil && len(marks) == 0
	})
}

// TestSharedKey_FormerVersionBetween (N127): a former version ran after this
// one, without the first directory: it left the list as it was and wrote the
// notes in its own form.
func TestSharedKey_FormerVersionBetween(t *testing.T) {
	d := oneLogin(t, false)
	d.asBefore(t, formerNotes{beside: true, list: true})
	first := withoutFirst(t)
	d.stopDaemon()
	b, err := os.ReadFile(d.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.path, []byte(first(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	d.thirdAsFirst(t)
	d.syncProfile(t, "plain")
	d.refused(t)
}

// TestSharedKey_ListDamaged (N127): the list of the directories does not
// read. Nobody can tell whose the records are, so nobody gets them.
func TestSharedKey_ListDamaged(t *testing.T) {
	d := oneLogin(t, false)
	if err := d.d.state.vault.st.Put(store.BucketSettings, dirsKey, []byte("{")); err != nil {
		t.Fatal(err)
	}
	d.changed(t, func(s string) string { return s })
	waitFor(t, func() bool { return copySynced(d.controller(), "app") })
	d.sync(t)
	if err := d.userBind(t, "bob.brown", bobsOwn); err == nil {
		t.Error("records are given without the list of the directories")
	}
	if raw, err := d.d.state.vault.st.Get(store.BucketSettings, ownerPrefix+dirstate.IDKey(bobKeyValue)); err != nil || len(raw) < 3 {
		t.Errorf("the note is gone: %q, %v", raw, err)
	}
}
