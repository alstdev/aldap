//go:build integration

package main

// Whose the records under a key are after people of two directories had it
// (SPEC §16.1). The people are made up.

import (
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/testdir"
	"aldap/internal/webapi"
)

// aside waits until no record is under the key of bob.brown.
func (d *twoDirs) aside(t *testing.T) {
	t.Helper()
	v := d.d.state.vault
	eventually(t, "the records leave the key", func() bool {
		recorded, err := v.shared.recordedKeys()
		return err == nil && !recorded[dirstate.IDKey(bobKeyValue)]
	})
}

// toldOf waits for the one alert about records that belong to nobody now.
func (d *twoDirs) toldOf(t *testing.T, people string) {
	t.Helper()
	eventually(t, "the alert about "+people, func() bool {
		told := d.recordAlerts()
		return len(told) == 1 && told[0].Reason == api.RecordsShared && told[0].Object == people
	})
}

// notHis checks that nothing of bob.brown opens anything as petro.new.
func (d *twoDirs) notHis(t *testing.T) {
	t.Helper()
	if d.plainBind(t, "petro.new", bobsOwn) == nil {
		t.Error("the application of the second directory: the password of bob.brown opens petro.new")
	}
	res, err := d.controller().PortalSignIn(t.Context(), webapi.UserCredentials{Name: "petro.new", Password: bobsOwn})
	if err != nil {
		t.Fatal(err)
	}
	if res.User.Key != "" {
		t.Errorf("the user page: the password of bob.brown opens the page of %q", res.User.Name)
	}
	for _, l := range d.controller().Locks() {
		if err := d.controller().Unlock(l.Target, l.Key, "", "", "admin"); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSharedKey_AfterTheAlert: petro.new of the second directory gets the
// number of bob.brown of the first one, who has an Insigno password; then the
// numbers differ again. The records are of bob.brown while his number is the
// same, else of nobody.
func TestSharedKey_AfterTheAlert(t *testing.T) {
	const petros, bobs, deleted = "the number of petro.new is changed", "the number of bob.brown is changed", "the entry of bob.brown is deleted"
	for name, want := range map[string]string{petros: "bob.brown:his", bobs: "", deleted: ""} { // who signs in with the former passwords
		t.Run(name, func(t *testing.T) {
			d := startTwoDirs(t)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.number(t, bobKeyValue)
			if got := d.signIns(t); got != "" {
				t.Fatalf("with one key: %s", got)
			}
			if told := d.recordAlerts(); len(told) != 1 || told[0].Reason != api.RecordsTwoDirectories {
				t.Fatalf("alerts with one key: %+v", told)
			}
			switch name {
			case petros:
				d.number(t, "T-9000")
			case bobs:
				d.setDirAttr(t, bobDN, "employeeNumber", "E-9000")
			case deleted:
				d.remove(t, bobDN)
			}
			d.syncProfile(t, "app")
			d.notHis(t)
			if want != "" {
				if got := d.signIns(t); got != want {
					t.Errorf("with a key for each: %q, want %q", got, want)
				}
				return
			}
			d.aside(t)
			d.notHis(t)
			d.toldOf(t, "bob.brown, petro.new")
			// Nothing of the former owner is in the way of the present one.
			d.setOwnPassword(t, "petro.new", petrosOwn)
			if err := d.plainBind(t, "petro.new", petrosOwn); err != nil {
				t.Errorf("with a password of the own: %v", err)
			}
			d.logsVerify(t)
		})
	}
}

// TestSharedKey_OtherCopyNotRead: the common key holds after a restart
// during which the directory of the other person does not answer and its copy
// in the store is of no use.
func TestSharedKey_OtherCopyNotRead(t *testing.T) {
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.number(t, bobKeyValue)
	d.notHis(t)
	d.stopDaemon()
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(&(objectClass=user)(!(uid=nobody)))")
	d.dc.Stop()
	d.running = restart(t, d.running)
	waitFor(t, func() bool { return copySynced(d.controller(), "plain") })
	d.syncProfile(t, "plain")
	if a := d.copied(t, "plain", "petro.new"); !a.Shared {
		t.Errorf("not marked: %+v", a)
	}
	d.notHis(t)
	if told := d.recordAlerts(); len(told) != 1 || told[0].Object != "ad, two" {
		t.Errorf("alerts: %+v", told)
	}
}

// TestSharedKey_OwnerLeft: bob.brown left his directory before a person of
// the second one gets the number: the records of bob.brown are in the store
// and open nothing as petro.new.
func TestSharedKey_OwnerLeft(t *testing.T) {
	for _, again := range []bool{false, true} {
		t.Run(map[bool]string{false: "running", true: "restarted"}[again], func(t *testing.T) {
			d := startTwoDirs(t)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.remove(t, bobDN)
			d.syncProfile(t, "app")
			if again {
				d.stopDaemon()
				d.running = d.back(t)
			}
			d.number(t, bobKeyValue)
			d.notHis(t)
			d.aside(t)
			d.notHis(t)
			d.setOwnPassword(t, "petro.new", petrosOwn)
			if err := d.plainBind(t, "petro.new", petrosOwn); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestSharedKey_OwnerLeft_WithoutCopy: the application of the second directory
// keeps no copy of it: the person is known by the sign-in alone, by the DN.
func TestSharedKey_OwnerLeft_WithoutCopy(t *testing.T) {
	twoDirsEnv(t)
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "upstream")
	two := &running{dc: testdir.StartFixture(t)}
	upstream, _, _ := strings.Cut(secondUpstream(two.dc.URL()), "[profile.plain.cache]")
	d := &twoDirs{running: startDaemonApp(t, newStoreKeys(t).fileTOML()+upstream, "auth = \"local\"\n"+replicaApp), two: two}
	d.people(t)
	d.syncProfile(t, "app")
	d.moved(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.remove(t, bobDN)
	d.syncProfile(t, "app")
	d.two.setDirAttr(t, petroDN, "employeeNumber", bobKeyValue)
	if err := d.plainBind(t, "petro.new", petrosDirPW); err != nil {
		t.Fatal(err)
	}
	d.aside(t)
	d.toldOf(t, petroDN+", bob.brown")
}

// TestSharedKey_BlockFollows: a block of the former owner of a key keeps that
// person out, whatever key the person has now, and not the present owner.
func TestSharedKey_BlockFollows(t *testing.T) {
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	v := d.d.state.vault
	key := dirstate.IDKey(bobKeyValue)
	if err := v.blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	d.number(t, bobKeyValue)
	d.setDirAttr(t, bobDN, "employeeNumber", "E-9000")
	d.syncProfile(t, "app")
	d.aside(t)
	bob, petro := d.copied(t, "app", "bob.brown"), dirstate.Account{}
	if !v.blocks.BlockedAccount(&bob) {
		t.Errorf("bob.brown is not blocked: %+v", bob)
	}
	eventually(t, "petro.new has the key alone and is not blocked", func() bool {
		petro = d.copied(t, "plain", "petro.new")
		return !petro.Shared && !v.blocks.BlockedAccount(&petro)
	})
	eventually(t, "the block has the present key", func() bool {
		b, ok := v.blocks.Find(dirstate.IDKey("E-9000"))
		return ok && b.Account == "bob.brown"
	})
	list, err := v.blocks.List()
	if err != nil || len(list) != 1 {
		t.Errorf("blocks: %+v, %v", list, err)
	}

	// One who is gone stays blocked when back, and lifting works then.
	d.number(t, "T-9000")
	d.number(t, "E-9000")
	entry := d.dc.Dir.Lookup(bobDN).Clone()
	d.remove(t, bobDN)
	d.syncProfile(t, "app")
	eventually(t, "the block left the key", func() bool { _, ok := v.blocks.Find(dirstate.IDKey("E-9000")); return !ok })
	if petro = d.copied(t, "plain", "petro.new"); v.blocks.BlockedAccount(&petro) {
		t.Error("petro.new is blocked with the block of one who left")
	}
	entry.Set("employeeNumber", "E-9001")
	if err := d.dc.Dir.Upsert(entry); err != nil {
		t.Fatal(err)
	}
	d.syncProfile(t, "app")
	if bob = d.copied(t, "app", "bob.brown"); !v.blocks.BlockedAccount(&bob) {
		t.Error("back in the directory: not blocked")
	}
}

// logsVerify checks the logs of the store.
func (d *twoDirs) logsVerify(t *testing.T) {
	t.Helper()
	got, err := d.d.state.seals.verify()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range got.Mismatches {
		t.Errorf("the log %s does not verify: %+v", m.Log, m)
	}
}

// TestSharedKey_SecondFactorAndHistory: neither the 2FA nor the sign-ins of
// the former owner are the present one's.
func TestSharedKey_SecondFactorAndHistory(t *testing.T) {
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Fatal(err)
	}
	v := d.d.state.vault
	key := dirstate.IDKey(bobKeyValue)
	if err := v.st.Put(store.BucketTOTP, key, []byte(`{"secret":"`+strings.Repeat("A", 28)+`"}`)); err != nil {
		t.Fatal(err)
	}
	signIns := func() int {
		if err := v.history.h.Flush(); err != nil {
			t.Fatal(err)
		}
		recs, err := v.history.h.Find(signin.Query{Keys: []string{key}, Keyed: true})
		if err != nil {
			t.Fatal(err)
		}
		return len(recs)
	}
	eventually(t, "the sign-in is in the history", func() bool { return signIns() > 0 })
	d.remove(t, bobDN)
	d.syncProfile(t, "app")
	d.number(t, bobKeyValue)
	d.aside(t)
	if n := signIns(); n != 0 {
		t.Errorf("%d sign-ins of bob.brown under the key of petro.new", n)
	}
	if hasKey(t, v.st, store.BucketTOTP, key) {
		t.Error("the 2FA of bob.brown is under the key of petro.new")
	}
	d.setOwnPassword(t, "petro.new", petrosOwn)
	if err := d.plainBind(t, "petro.new", petrosOwn); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the sign-in of petro.new is under the key", func() bool { return signIns() == 1 })
	d.logsVerify(t)
}
