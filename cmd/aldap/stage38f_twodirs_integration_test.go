//go:build integration

package main

// People of two directories of kind = "generic" with one record key
// (SPEC §16.1). The people are made up.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/testdir"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// twoDirs is a daemon with the directories ad (application app) and two
// (application plain), both with people of their own.
type twoDirs struct {
	*running
	two *running // its directory only
}

const (
	bobKeyValue = "E-bob.brown"
	petroDN     = aliceDN // the entry of petro.new in the second directory
	bobsOwn     = "Correct-Horse-Battery-7"
	petrosOwn   = "Purple-Lantern-Garden-4"
	petrosDirPW = "alice.adams-pass" // of his entry in the second directory
)

// secondUpstream is the table of the second directory and of the copy of
// its application.
func secondUpstream(url string) string {
	return fmt.Sprintf("\n[upstream.two]\nkind = \"generic\"\nid_attribute = \"employeeNumber\"\nservers = [%q]\nbind_dn = %q\nbind_password_env = \"ALDAP_TEST_SVC_PW\"\nbase_dn = \"DC=test,DC=aldap\"\naudit_service_account = false\n[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n", url, tSvcDN)
}

func twoDirsEnv(t *testing.T) {
	t.Helper()
	genericEnv(t)
	vaultMode(t)
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", "two")
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "local")
	// A password that opens nothing now is tried again a moment later.
	t.Setenv("ALDAP_RATELIMIT_NEGATIVE_CACHE_TTL", "1ms")
}

// people gives both directories their people: petro.new of the second one
// has a number of his own. No value is one of both for a moment either: the
// copies are read meanwhile, and a key in common is given back in the
// background.
func (d *twoDirs) people(t *testing.T) {
	t.Helper()
	d.genericUsers(t, nil)
	d.peopleOfTwo(t)
}

// peopleOfTwo gives the second directory its people.
func (d *twoDirs) peopleOfTwo(t *testing.T) {
	t.Helper()
	for _, e := range d.two.dc.Dir.FindByAttr("objectClass", "user") {
		if !strings.Contains(e.DN, "OU=Office") && !strings.Contains(e.DN, "OU=Branch") {
			continue
		}
		sam := e.First("sAMAccountName")
		for _, av := range [][2]string{
			{"employeeNumber", "T-E-" + sam}, {"description", "D-E-" + sam},
			{"uid", "two." + sam}, {"sAMAccountName", "two." + sam}, {"userPrincipalName", "two." + sam + "@test.aldap"},
		} {
			d.two.setDirAttr(t, e.DN, av[0], av[1])
		}
	}
	for a, v := range map[string]string{"uid": "petro.new", "sAMAccountName": "petro.new", "userPrincipalName": "petro.new@test.aldap", "displayName": "Petro New"} {
		d.two.setDirAttr(t, petroDN, a, v)
	}
}

func startTwoDirs(t *testing.T) *twoDirs {
	t.Helper()
	twoDirsEnv(t)
	two := &running{dc: testdir.StartFixture(t)}
	d := &twoDirs{running: startDaemonApp(t, newStoreKeys(t).fileTOML()+secondUpstream(two.dc.URL()), "auth = \"local\"\n"+replicaApp), two: two}
	d.people(t)
	d.sync(t)
	d.moved(t)
	return d
}

// moved waits until the records of both directories have their present keys.
func (d *twoDirs) moved(t *testing.T) {
	t.Helper()
	keys := d.d.state.vault.keys
	waitFor(t, func() bool { return !keys.moving("ad") && !keys.moving("two") })
}

func (d *twoDirs) sync(t *testing.T) {
	t.Helper()
	d.syncProfile(t, "app")
	d.syncProfile(t, "plain")
}

// number gives petro.new a value of id_attribute and syncs his directory.
func (d *twoDirs) number(t *testing.T, value string) {
	t.Helper()
	d.two.setDirAttr(t, petroDN, "employeeNumber", value)
	d.syncProfile(t, "plain")
}

// signIns are the people whose Insigno passwords open an application now:
// the passwords of both are tried in both.
func (d *twoDirs) signIns(t *testing.T) string {
	t.Helper()
	var out []string
	for _, pw := range []string{bobsOwn, petrosOwn} {
		if d.userBind(t, "bob.brown", pw) == nil {
			out = append(out, "bob.brown:"+map[string]string{bobsOwn: "his", petrosOwn: "petro's"}[pw])
		}
		if d.plainBind(t, "petro.new", pw) == nil {
			out = append(out, "petro.new:"+map[string]string{bobsOwn: "bob's", petrosOwn: "his"}[pw])
		}
	}
	// The wrong passwords of the test close no account for its next step.
	for _, l := range d.controller().Locks() {
		if err := d.controller().Unlock(l.Target, l.Key, "", "", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	return strings.Join(out, " ")
}

// copied is an account of the copy of an application, whatever its key.
func (d *twoDirs) copied(t *testing.T, profile, name string) dirstate.Account {
	t.Helper()
	data, ok := d.d.copyOf(profile)
	if !ok {
		t.Fatalf("no copy of %s", profile)
	}
	for _, a := range vdir.ReplicaAccounts(data) {
		if a.Name() == name {
			return a
		}
	}
	t.Fatalf("%s is not in the copy of %s", name, profile)
	return dirstate.Account{}
}

// TestStage38f_TwoDirectories: when a person of the second directory gets
// the record key of a person of the first one, the records belong to
// neither until the keys differ again: no password opens anything, nobody
// finds the accounts, the alert names the directories, and nothing is lost.
func TestStage38f_TwoDirectories(t *testing.T) {
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.setOwnPassword(t, "petro.new", petrosOwn)
	if got := d.signIns(t); got != "bob.brown:his petro.new:his" {
		t.Fatalf("before: %s", got)
	}
	if told := d.recordAlerts(); len(told) != 0 {
		t.Fatalf("alerts before: %+v", told)
	}
	key := dirstate.IDKey(bobKeyValue)

	d.number(t, bobKeyValue)
	if got := d.signIns(t); got != "" {
		t.Errorf("with one key: %s", got)
	}
	for _, name := range []string{"bob.brown", "petro.new"} {
		if ca, err := d.d.findCopyAccount(name); !errors.Is(err, api.ErrNotFound) {
			t.Errorf("%s has a card: %+v %v", name, ca, err)
		}
		if _, err := d.d.personOf(t.Context(), name); !errors.Is(err, api.ErrBadRequest) {
			t.Errorf("the personal data of %s: %v", name, err)
		}
		if _, err := d.controller().UserLinkAs(t.Context(), name, "admin", "admin"); err == nil {
			t.Errorf("%s gets a link to set a password", name)
		}
	}
	told := d.recordAlerts()
	if len(told) != 1 || told[0].Reason != api.RecordsTwoDirectories || told[0].Object != "ad, two" || told[0].Accounts != 1 || told[0].Since.IsZero() {
		t.Errorf("alerts: %+v", told)
	}
	if !strings.Contains(d.logs.String(), `"upstreams":"ad, two","keys":1`) {
		t.Error("the log does not tell the accounts")
	}

	// A block under the key keeps both out, also when the key is told apart
	// by nothing else.
	v := d.d.state.vault
	if err := v.blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	for profile, name := range map[string]string{"app": "bob.brown", "plain": "petro.new"} {
		if a := d.copied(t, profile, name); !a.Shared || a.Key() != "" || !v.blocks.BlockedAccount(&a) {
			t.Errorf("%s: %+v", name, a)
		}
	}
	if err := v.blocks.Remove(key, "admin", dirstate.SourcePanel); err != nil {
		t.Fatal(err)
	}

	// Nobody left, and the records wait: also after a restart.
	for _, ca := range d.d.lostCopyAccounts(nil) {
		if ca.acct.OwnKey() == key {
			t.Errorf("lost access: %+v", ca)
		}
	}
	d.stopDaemon()
	d.running = d.back(t)
	if got := d.signIns(t); got != "" {
		t.Errorf("after a restart: %s", got)
	}
	d.sync(t)
	if got := d.signIns(t); got != "" {
		t.Errorf("after a restart and a sync: %s", got)
	}
	d.number(t, "T-9000")
	if got := d.signIns(t); got != "bob.brown:his" {
		t.Errorf("with a key for each: %s", got)
	}
	if told := d.recordAlerts(); len(told) != 0 {
		t.Errorf("alerts after: %+v", told)
	}
}

// back starts the daemon again after stopDaemon.
func (d *twoDirs) back(t *testing.T) *running {
	t.Helper()
	r := restart(t, d.running)
	waitFor(t, func() bool { return copySynced(r.controller(), "app") && copySynced(r.controller(), "plain") })
	return r
}

// TestStage38f_TwoDirectories_OnePerson: a person who is one entry of both
// keeps the records: two names of one server, or two copies of one entry.
func TestStage38f_TwoDirectories_OnePerson(t *testing.T) {
	const entry = "6f1c1f0e-0000-4000-8000-0000000000b0"
	for _, same := range []string{"server", "entry"} {
		t.Run(same, func(t *testing.T) {
			twoDirsEnv(t)
			two := &running{dc: testdir.StartFixture(t)}
			extra := newStoreKeys(t).fileTOML() + secondUpstream(two.dc.URL())
			r := startDaemonApp(t, extra, "auth = \"local\"\n"+replicaApp)
			d := &twoDirs{running: r, two: two}
			if same == "entry" {
				// The entry has it from its creation: an entryUUID never
				// changes, and another one under the same key is another person.
				d.setDirAttr(t, bobDN, "entryUUID", entry)
				two.setDirAttr(t, bobDN, "entryUUID", entry)
			}
			d.genericUsers(t, nil)
			two.genericUsers(t, nil)
			if same == "server" {
				r.reloadWith(t, func(s string) string { return strings.Replace(s, two.dc.URL(), r.dc.URL(), 1) })
			} else {
				d.people(t)
				two.setDirAttr(t, bobDN, "uid", "bob.brown")
				two.setDirAttr(t, bobDN, "sAMAccountName", "bob.brown")
				two.setDirAttr(t, bobDN, "employeeNumber", bobKeyValue)
			}
			d.sync(t)
			d.moved(t)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			if err := errors.Join(d.userBind(t, "bob.brown", bobsOwn), d.plainBind(t, "bob.brown", bobsOwn)); err != nil {
				t.Error(err)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts: %+v", told)
			}
		})
	}
}

// TestStage38f_TwoDirectories_WithoutCopy: an application that keeps no copy
// of the second directory reads the person at the sign-in, and the common
// key is told then.
func TestStage38f_TwoDirectories_WithoutCopy(t *testing.T) {
	twoDirsEnv(t)
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "upstream")
	two := &running{dc: testdir.StartFixture(t)}
	upstream, _, _ := strings.Cut(secondUpstream(two.dc.URL()), "[profile.plain.cache]")
	d := &twoDirs{running: startDaemonApp(t, newStoreKeys(t).fileTOML()+upstream, "auth = \"local\"\n"+replicaApp), two: two}
	d.people(t)
	d.syncProfile(t, "app")
	d.moved(t)
	if err := d.plainBind(t, "petro.new", petrosDirPW); err != nil {
		t.Fatal(err)
	}
	if told := d.recordAlerts(); len(told) != 0 {
		t.Fatalf("with a key for each: %+v", told)
	}
	d.two.setDirAttr(t, petroDN, "employeeNumber", bobKeyValue)
	waitFor(t, func() bool {
		if err := d.plainBind(t, "petro.new", petrosDirPW); err != nil {
			t.Fatal(err)
		}
		told := d.recordAlerts()
		return len(told) == 1 && told[0].Reason == api.RecordsTwoDirectories && told[0].Object == "ad, two" && told[0].Accounts == 1
	})
}

// admin reports whether an entry has a role in the console.
func (d *twoDirs) admin(t *testing.T, cn string) bool {
	t.Helper()
	admins, err := d.controller().Admins()
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(admins, func(a webapi.Admin) bool { return strings.HasPrefix(a.Account, cn+",") })
}

// TestStage38f_TwoDirectories_Administrator: an administrator whose key a
// person of the other directory has too has no role until the key is his
// own, whether or not an application has him; the records stay.
func TestStage38f_TwoDirectories_Administrator(t *testing.T) {
	for _, where := range []string{"application", "selection"} {
		t.Run(where, func(t *testing.T) {
			twoDirsEnv(t)
			t.Setenv("ALDAP_WEB_ADMIN_UPSTREAM", "ad")
			if where == "selection" {
				t.Setenv("ALDAP_PROFILE_APP_FILTER", "(&(objectClass=user)(!(uid=bob.brown)))")
			}
			two := &running{dc: testdir.StartFixture(t)}
			web, _, _ := webTOML(t, freePort(t))
			d := &twoDirs{running: startDaemonApp(t, web+pageGroups+newStoreKeys(t).fileTOML()+secondUpstream(two.dc.URL()), "auth = \"local\"\n"+replicaApp), two: two}
			d.people(t)
			d.setDirAttr(t, "CN=Directors,CN=Users,DC=test,DC=aldap", "member", bobDN)
			d.sync(t)
			v := d.d.state.vault
			d.moved(t)
			v.adminKick <- struct{}{}
			waitFor(t, func() bool { return d.admin(t, "CN=Bob Brown") })
			key := dirstate.IDKey(bobKeyValue)
			bob := vault.Account{Key: key, Name: "bob.brown", Names: []string{"bob.brown"}}
			if err := v.pw.SetPassword(t.Context(), bob, []byte(bobsOwn), vault.ViaLink); err != nil {
				t.Fatal(err)
			}
			if !hasKey(t, v.st, store.BucketAdmins, key) {
				t.Fatal("the selection is not in the store")
			}
			// What the console keeps for him: a role that is back finds it.
			if err := errors.Join(v.st.Put(store.BucketConsolePasswords, key, []byte("{}")), v.cfgs.MarkSeen(key, "intro"),
				v.st.Put(store.BucketConsoleConfig, "draft/"+key, []byte(`{"account":"`+key+`","name":"bob.brown","values":{"log.level":"\"info\""}}`))); err != nil {
				t.Fatal(err)
			}

			d.number(t, bobKeyValue)
			if d.admin(t, "CN=Bob Brown") {
				t.Error("an administrator by the key of two people")
			}
			// A sync of the selection finds the same.
			n := strings.Count(d.logs.String(), "administrator selection synced")
			v.adminKick <- struct{}{}
			waitFor(t, func() bool { return strings.Count(d.logs.String(), "administrator selection synced") > n })
			if d.admin(t, "CN=Bob Brown") || !hasKey(t, v.st, store.BucketAdmins, key) {
				t.Error("after a sync of the selection")
			}
			// The store says it as well: after a restart the role stays out
			// of force before the other directory is read.
			stored, err := dirstate.LoadAdmins(v.st)
			if err != nil || !slices.ContainsFunc(stored, func(a dirstate.Admin) bool { return a.Account.DN == bobDN && a.Account.Shared }) {
				t.Errorf("the stored selection: %+v, %v", stored, err)
			}
			if !hasKey(t, v.st, store.BucketConsolePasswords, key) || !hasKey(t, v.st, store.BucketConsoleConfig, "seen/"+key) || !hasKey(t, v.st, store.BucketConsoleConfig, "draft/"+key) {
				t.Error("what the admin panel keeps for the administrator is gone")
			}
			if !hasKey(t, v.st, store.BucketPasswords, key) || !slices.ContainsFunc(d.recordAlerts(), func(a api.Alert) bool { return a.Reason == api.RecordsTwoDirectories }) {
				t.Error("the records are gone, or no alert")
			}

			d.number(t, "T-9000")
			if !d.admin(t, "CN=Bob Brown") {
				t.Error("no role with a key of his own")
			}
		})
	}
}

// TestStage38f_TwoDirectories_Move: when id_attribute changes, the records
// that people of two directories had in common go to neither, whichever
// directory comes first and whichever changes.
func TestStage38f_TwoDirectories_Move(t *testing.T) {
	for _, changes := range []string{"two", "ad", "both"} {
		t.Run(changes, func(t *testing.T) {
			d := startTwoDirs(t)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.setOwnPassword(t, "dan.davis", petrosOwn)
			d.number(t, bobKeyValue)
			for _, e := range d.dc.Dir.FindByAttr("objectClass", "user") {
				if n := e.First("employeeNumber"); n != "" {
					d.setDirAttr(t, e.DN, "description", "A-"+n)
				}
			}
			if changes != "two" {
				t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "description")
			}
			d.reloadWith(t, func(s string) string {
				if changes == "ad" {
					return s
				}
				return strings.Replace(s, "id_attribute = \"employeeNumber\"", "id_attribute = \"description\"", 1)
			})
			d.moved(t)
			if got := d.signIns(t); got != "" {
				t.Errorf("after the move: %s", got)
			}
			if err := d.userBind(t, "dan.davis", petrosOwn); err != nil {
				t.Errorf("the records of another person: %v", err)
			}
			told := d.recordAlerts()
			if len(told) != 1 || told[0].Reason != api.RecordsShared || told[0].Object != "bob.brown, petro.new" {
				t.Errorf("alerts: %+v", told)
			}
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.setOwnPassword(t, "petro.new", petrosOwn)
			if got := d.signIns(t); got != "bob.brown:his petro.new:his" {
				t.Errorf("with new passwords: %s", got)
			}
		})
	}
}

// TestStage38f_TwoDirectories_MoveWaits: records with a key that the last
// copy of the other directory had too wait for its next copy.
func TestStage38f_TwoDirectories_MoveWaits(t *testing.T) {
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.number(t, bobKeyValue)
	for _, e := range d.dc.Dir.FindByAttr("objectClass", "user") {
		if n := e.First("employeeNumber"); n != "" {
			d.setDirAttr(t, e.DN, "description", "A-"+n)
		}
	}
	url := d.two.dc.URL()
	d.two.dc.Stop()
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "description")
	other := func(s string) string {
		return strings.Replace(s, "id_attribute = \"employeeNumber\"", "id_attribute = \"description\"", 1)
	}
	d.reloadWith(t, other)
	v := d.d.state.vault
	eventually(t, "the move waits", func() bool {
		return strings.Contains(d.logs.String(), "account records not moved yet: another directory had an account with the same record key")
	})
	if !v.keys.moving("ad") || d.userBind(t, "bob.brown", bobsOwn) == nil {
		t.Error("the records moved without the copy of the other directory")
	}
	d.two = &running{dc: testdir.StartFixture(t)}
	d.people(t)
	d.two.setDirAttr(t, petroDN, "employeeNumber", bobKeyValue)
	d.reloadWith(t, func(s string) string { return strings.Replace(s, url, d.two.dc.URL(), 1) })
	d.moved(t)
	if got := d.signIns(t); got != "" {
		t.Errorf("after the move: %s", got)
	}
	if told := d.recordAlerts(); len(told) != 1 || told[0].Object != "bob.brown, petro.new" {
		t.Errorf("alerts: %+v", told)
	}
}
