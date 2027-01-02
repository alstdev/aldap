//go:build integration

package main

// Whose the records under a key are when the configuration of the directories
// changes, after the terms, and without copies (SPEC §16.1). The people are
// made up.

import (
	"os"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/privacy"
	"aldap/internal/testdir"
	"aldap/internal/webapi"
)

// changed stops the daemon, changes its configuration file and starts it
// again.
func (d *twoDirs) changed(t *testing.T, edit func(string) string) {
	t.Helper()
	d.stopDaemon()
	b, err := os.ReadFile(d.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.path, []byte(edit(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	d.running = restart(t, d.running)
	waitFor(t, func() bool { return copySynced(d.controller(), "plain") })
	d.syncProfile(t, "plain")
}

// withoutFirst takes the directory ad and its application out of a
// configuration and out of the environment.
func withoutFirst(t *testing.T) func(string) string {
	t.Helper()
	for _, k := range []string{"ALDAP_UPSTREAM_AD_KIND", "ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "ALDAP_PROFILE_APP_FILTER"} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
	return func(s string) string {
		i, j := strings.Index(s, "[upstream.ad]"), strings.Index(s, "[profile.plain]")
		return s[:i] + strings.Replace(s[j:], `upstream = "ad"`, `upstream = "two"`, 1)
	}
}

// login gives the person of the second directory another login.
func (d *twoDirs) login(t *testing.T, name string) {
	t.Helper()
	for _, a := range []string{"uid", "sAMAccountName"} {
		d.two.setDirAttr(t, petroDN, a, name)
	}
}

// opens reports whether the password of bob.brown opens the application of
// the second directory for the login.
func (d *twoDirs) opens(t *testing.T, login string) bool {
	t.Helper()
	ok := d.plainBind(t, login, bobsOwn) == nil
	for _, l := range d.controller().Locks() {
		if err := d.controller().Unlock(l.Target, l.Key, "", "", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	return ok
}

// TestSharedKey_DirectoryRemoved (N113): the directory of the owner of the
// records is taken out of the configuration. The person of the other one,
// with the same login or not, who had the key too or gets it later, gets
// none of the records, and the alert names both.
func TestSharedKey_DirectoryRemoved(t *testing.T) {
	for _, c := range []struct {
		name, login, told string
		together          bool // both had the key before
	}{
		{"both had the key", "petro.new", "bob.brown, petro.new", true},
		{"both had the key and the login", "bob.brown", "bob.brown (ad), bob.brown (two)", true},
		{"the key comes later, one login", "bob.brown", "bob.brown (ad), bob.brown (two)", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := startTwoDirs(t)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.login(t, c.login)
			if c.together {
				d.number(t, bobKeyValue)
			}
			d.syncProfile(t, "plain")
			if d.opens(t, c.login) {
				t.Fatal("before: the password of the first opens the second")
			}
			first := withoutFirst(t)
			d.changed(t, first)
			if !c.together {
				d.number(t, bobKeyValue)
			}
			if d.opens(t, c.login) {
				t.Error("the password of bob.brown of the removed directory opens the application as " + c.login)
			}
			d.aside(t)
			if d.opens(t, c.login) {
				t.Error("after the records left the key: the password of bob.brown opens the application")
			}
			d.toldOf(t, c.told)
		})
	}
}

// TestSharedKey_DirectoryRenamed (N113): the directory of the owner got
// another name in the configuration, which is not a removal: the records stay
// with the person, also when both had the key at that time.
func TestSharedKey_DirectoryRenamed(t *testing.T) {
	for _, together := range []bool{false, true} {
		t.Run(map[bool]string{false: "a key for each", true: "both had the key"}[together], func(t *testing.T) {
			d := startTwoDirs(t)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.login(t, "bob.brown")
			if together {
				d.number(t, bobKeyValue)
			}
			d.syncProfile(t, "plain")
			t.Setenv("ALDAP_UPSTREAM_CORP_KIND", "generic")
			t.Setenv("ALDAP_UPSTREAM_CORP_ID_ATTRIBUTE", "employeeNumber")
			for _, k := range []string{"ALDAP_UPSTREAM_AD_KIND", "ALDAP_UPSTREAM_AD_ID_ATTRIBUTE"} {
				if err := os.Unsetenv(k); err != nil {
					t.Fatal(err)
				}
			}
			d.changed(t, func(s string) string {
				return strings.NewReplacer("[upstream.ad]", "[upstream.corp]", "[upstream.ad.", "[upstream.corp.", `upstream = "ad"`, `upstream = "corp"`).Replace(s)
			})
			waitFor(t, func() bool { return copySynced(d.controller(), "app") })
			d.sync(t)
			if together {
				if d.userBind(t, "bob.brown", bobsOwn) == nil || d.opens(t, "bob.brown") {
					t.Error("with one key the password opens an application")
				}
				d.number(t, "T-9000")
			}
			d.settled(t)
			if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
				t.Errorf("bob.brown of the renamed directory: %v", err)
			}
			if d.opens(t, "bob.brown") {
				t.Error("the password opens the application of the other directory")
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts: %+v", told)
			}
		})
	}
}

// TestSharedKey_DirectoryBack (N113): the directory of the owner is out of
// the configuration for a while; nobody else has the key. When it is back,
// so are the records.
func TestSharedKey_DirectoryBack(t *testing.T) {
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.login(t, "bob.brown")
	d.syncProfile(t, "plain")
	was, err := os.ReadFile(d.path)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, k := range []string{"ALDAP_UPSTREAM_AD_KIND", "ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "ALDAP_PROFILE_APP_FILTER"} {
		env[k] = os.Getenv(k)
	}
	d.changed(t, withoutFirst(t))
	if d.opens(t, "bob.brown") {
		t.Error("the password opens the application of the other directory")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	d.changed(t, func(string) string { return string(was) })
	waitFor(t, func() bool { return copySynced(d.controller(), "app") })
	d.sync(t)
	if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("the directory is back: %v", err)
	}
	if d.opens(t, "bob.brown") {
		t.Error("the directory is back: the password opens the application of the other one")
	}
}

// TestSharedKey_RequestsAfterTheTerm (N114): bob.brown left, everything that
// gives something went with its term, and only the closed request about the
// personal data, which is kept longer, is under the key. A person of the other
// directory who gets the key then reads nothing of it.
func TestSharedKey_RequestsAfterTheTerm(t *testing.T) {
	t.Setenv("ALDAP_PRIVACY_ANONYMISE_AFTER_DAYS", "90")
	t.Setenv("ALDAP_PRIVACY_SIGNIN_HISTORY_DAYS", "30")
	clk := privacyClock(t)
	d := startTwoDirs(t)
	key := dirstate.IDKey(bobKeyValue)
	req, err := d.controller().PortalRequestCreate(t.Context(), key, "bob.brown", webapi.PortalRequestNew{Type: privacy.ReqErase, Comment: "the text of bob.brown", Lang: "en"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.controller().CloseRequest(t.Context(), req.ID, api.DataRequestClose{Outcome: privacy.OutcomeDone, Answer: "done"}, "admin"); err != nil {
		t.Fatal(err)
	}
	v := d.d.state.vault
	lost := func() bool {
		recs, err := v.lostRecords()
		_, ok := recs[key]
		return err == nil && ok
	}
	d.sync(t)
	d.remove(t, bobDN)
	d.syncProfile(t, "app")
	eventually(t, "the record of the lost access", lost)
	for range 3 { // a closed request is kept for a year at least
		clk.add(100 * 24 * time.Hour)
		d.sync(t)
		d.controller() // it sets the hooks of the pass
		// The copies are read at the real time, which the clock left behind.
		hooks := *v.planned.Load()
		of := hooks.lost
		hooks.lost = func(time.Time) ([]privacy.Lost, bool) { return of(time.Now()) }
		v.planned.Store(&hooks)
		v.plannedTick(t.Context())
	}
	if lost() {
		t.Fatal("bob.brown is not forgotten after the terms")
	}
	d.sync(t)
	d.aside(t)
	if got, err := d.controller().PortalPrivacy(t.Context(), key); err != nil || len(got.Requests) != 1 {
		t.Fatalf("the request is not under the key any more: %+v, %v", got.Requests, err)
	}
	d.number(t, bobKeyValue)
	petro := func() dirstate.Account { return d.copied(t, "plain", "petro.new") }
	if a := petro(); a.OwnKey() != key {
		t.Fatalf("petro.new has another key: %+v", a)
	}
	eventually(t, "petro.new has the key alone", func() bool { a := petro(); return !a.Shared })
	got, err := d.controller().PortalPrivacy(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range got.Requests {
		one, err := d.controller().PortalRequest(t.Context(), key, q.ID)
		t.Errorf("petro.new reads the request of bob.brown: %+v, %v", one, err)
	}
}

// TestSharedKey_NoCopies (N115): neither application keeps a copy.
// bob.brown signs in first, then a person of the second directory with the
// same number: the second one is kept from the records at once, both are
// after that, and the alert is there without a reload.
func TestSharedKey_NoCopies(t *testing.T) {
	twoDirsEnv(t)
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "upstream")
	two := &running{dc: testdir.StartFixture(t)}
	upstream, _, _ := strings.Cut(secondUpstream(two.dc.URL()), "[profile.plain.cache]")
	d := &twoDirs{running: startDaemonApp(t, newStoreKeys(t).fileTOML()+upstream, "auth = \"upstream\"\n"), two: two}
	d.people(t)
	d.moved(t)
	d.two.setDirAttr(t, petroDN, "employeeNumber", bobKeyValue)
	v := d.d.state.vault
	key := dirstate.IDKey(bobKeyValue)
	if err := d.userBind(t, "bob.brown", d.dc.Dir.Lookup(bobDN).First("userPassword")); err != nil {
		t.Fatalf("bob.brown: %v", err)
	}
	eventually(t, "the note of bob.brown", func() bool {
		v.shared.mu.Lock()
		defer v.shared.mu.Unlock()
		o := v.shared.owners[key]
		return o.Upstream == "ad"
	})
	if err := d.plainBind(t, "petro.new", petrosDirPW); err != nil {
		t.Fatalf("petro.new: %v", err)
	}
	if told := d.recordAlerts(); len(told) != 1 || told[0].Reason != api.RecordsTwoDirectories || told[0].Object != "ad, two" {
		t.Errorf("alerts after the first sign-in of the second person: %+v", told)
	}
	eventually(t, "both are kept from the records", func() bool {
		bob, petro := dirstate.Account{DN: bobDN, SAM: "bob.brown", ID: bobKeyValue}, dirstate.Account{DN: petroDN, SAM: "petro.new", ID: bobKeyValue}
		v.shared.mark("ad", &bob)
		v.shared.mark("two", &petro)
		return bob.Shared && petro.Shared
	})
}
