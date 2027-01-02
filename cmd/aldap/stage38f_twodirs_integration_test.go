//go:build integration

package main

// People of two directories and one record key in two places (SPEC §50.2,
// rules 3 and 6). The people are made up.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/identity"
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
	two  *running // its directory only
	kind string
}

const (
	petroDN   = aliceDN // the entry of petro.new in the second directory
	twinDN    = "CN=Twin,OU=Office,DC=test,DC=aldap"
	bobsOwn   = "Correct-Horse-Battery-7"
	petrosOwn = "Purple-Lantern-Garden-4"
)

// bothKinds are the kinds of a directory: a record key is the objectGUID of
// one and the entryUUID of the other.
var bothKinds = []string{"ad", "generic"}

// secondUpstream is the table of the second directory.
func secondUpstream(kind, url string) string {
	return fmt.Sprintf("\n[upstream.two]\nkind = %q\nservers = [%q]\nbind_dn = %q\nbind_password_env = \"ALDAP_TEST_SVC_PW\"\nbase_dn = \"DC=test,DC=aldap\"\naudit_service_account = false\n", kind, url, tSvcDN)
}

// plainReplica gives the application plain a copy of its directory.
const plainReplica = "[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n"

func twoDirsEnv(t *testing.T, kind string) {
	t.Helper()
	if kind == "generic" {
		genericEnv(t)
	}
	vaultMode(t)
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", "two")
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "local")
	// Everybody tries every password at every step (signIns): the limits, which
	// these tests are not about, would answer instead of the accounts.
	for key, v := range map[string]string{"NEGATIVE_CACHE_TTL": "1ms", "DELAY_BASE": "1ms", "DELAY_MAX": "1ms", "CONSTANT_TIME_BIND_FAIL": "false", "ACCOUNT_MAX_FAILURES": "1000", "ACCOUNT_TOTAL_MAX_FAILURES": "1000", "IP_BIND_RPS": "1000", "IP_BIND_BURST": "1000"} {
		t.Setenv("ALDAP_RATELIMIT_"+key, v)
	}
}

// identify gives an entry identifiers made of a name; one of a directory
// never changes (SPEC §50.2, rule 1), so this is done before anybody reads
// the entry.
func identify(e *testdir.Entry, name string) {
	guid := sha256.Sum256([]byte(name))
	e.Set("objectGUID", string(guid[:16]))
	e.Set("entryUUID", testdir.UUID(name))
}

// otherPeople starts a directory with the same names of entries as the first
// one and other people: every login begins with the name, but petro.new.
func otherPeople(t *testing.T, name string) *running {
	t.Helper()
	two := &running{dc: testdir.StartFixture(t)}
	for _, e := range two.dc.Dir.FindByAttr("objectClass", "user") {
		n := e.Clone()
		identify(n, name+" "+e.DN)
		if strings.Contains(e.DN, "OU=Office") || strings.Contains(e.DN, "OU=Branch") {
			login := name + "." + e.First("sAMAccountName")
			if e.DN == petroDN {
				login = "petro.new"
			}
			for _, a := range []string{"uid", "sAMAccountName", "displayName"} {
				n.Set(a, login)
			}
			n.Set("userPrincipalName", login+"@test.aldap")
		}
		two.upsert(t, n)
	}
	return two
}

func startTwoDirs(t *testing.T, kind string) *twoDirs {
	t.Helper()
	twoDirsEnv(t, kind)
	d := &twoDirs{two: otherPeople(t, "two"), kind: kind}
	d.running = startDaemonApp(t, newStoreKeys(t).fileTOML()+secondUpstream(kind, d.two.dc.URL())+plainReplica, "auth = \"local\"\n"+replicaApp)
	d.genericUsers(t)
	d.sync(t)
	return d
}

func (d *twoDirs) sync(t *testing.T) {
	t.Helper()
	d.syncProfile(t, "app")
	d.syncProfile(t, "plain")
}

// bobKey is the record key of bob.brown.
func (d *twoDirs) bobKey(t *testing.T) string {
	t.Helper()
	return d.keyOf(t, d.kind, bobDN)
}

// twinOf is an entry with the identifiers of bob.brown and a login of its
// own, as a restored or a test copy of a directory has it.
func (d *twoDirs) twinOf(t *testing.T) *testdir.Entry {
	t.Helper()
	bob := d.dc.Dir.Lookup(bobDN)
	e := &testdir.Entry{DN: twinDN, Attrs: bob.Clone().Attrs}
	for a, v := range map[string]string{"distinguishedName": twinDN, "cn": "Twin", "uid": "twin", "sAMAccountName": "twin", "displayName": "Twin", "userPrincipalName": "twin@test.aldap", "mail": "twin@test.aldap", "userPassword": "twin-pass"} {
		e.Set(a, v)
	}
	return e
}

// signIns are the people whom a password opens an application now: everybody
// tries the passwords of both and the one of the twin in both applications.
func (d *twoDirs) signIns(t *testing.T) string {
	t.Helper()
	var out []string
	whose := map[string]string{bobsOwn: "bob's", petrosOwn: "petro's", "twin-pass": "twin's"}
	for _, app := range []struct {
		name string
		bind func(*testing.T, string, string) error
	}{{"app", d.userBind}, {"plain", d.plainBind}} {
		for _, name := range []string{"bob.brown", "petro.new", "twin"} {
			for _, pw := range []string{bobsOwn, petrosOwn, "twin-pass"} {
				if app.bind(t, name, pw) == nil {
					out = append(out, name+" in "+app.name+" with "+whose[pw])
				}
			}
		}
	}
	return strings.Join(out, ", ")
}

const (
	bobSignsIn   = "bob.brown in app with bob's"
	petroSignsIn = "petro.new in plain with petro's"
	bothSignIn   = bobSignsIn + ", " + petroSignsIn
)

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

// told checks the one alert about a key in two places.
func (d *twoDirs) told(t *testing.T, directories string, people ...string) {
	t.Helper()
	told := d.recordAlerts()
	if len(told) != 1 || told[0].Reason != api.RecordsTwoDirectories || told[0].Object != directories || told[0].Accounts != 1 || told[0].Since.IsZero() ||
		len(told[0].Names) != 1 || !slices.Contains(people, told[0].Names[0]) {
		t.Errorf("alerts: %+v", told)
	}
}

// back starts the daemon again after stopDaemon.
func (d *twoDirs) back(t *testing.T) *running {
	t.Helper()
	r := restart(t, d.running)
	waitFor(t, func() bool { return copySynced(r.controller(), "app") && copySynced(r.controller(), "plain") })
	return r
}

// TestStage38f_TwoDirectories is TESTING.md 674: an entry of the second
// directory has the key of a person of the first one. Neither signs in, by
// any password, and neither has records, while everybody else does; a block
// holds for both; the alert names the directories. Nothing is lost: with the
// entry gone the person signs in as before.
func TestStage38f_TwoDirectories(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			d := startTwoDirs(t, kind)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.setOwnPassword(t, "petro.new", petrosOwn)
			if got := d.signIns(t); got != bothSignIn {
				t.Fatalf("before: %s", got)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Fatalf("alerts before: %+v", told)
			}
			key := d.bobKey(t)

			d.two.upsert(t, d.twinOf(t))
			d.syncProfile(t, "plain")
			if got := d.signIns(t); got != petroSignsIn {
				t.Errorf("with one key: %s", got)
			}
			for _, name := range []string{"bob.brown", "twin"} {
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
			d.told(t, "ad, two", "bob.brown", "twin")
			if !strings.Contains(d.logs.String(), `"upstreams":"ad, two","keys":1`) {
				t.Error("the log does not tell the accounts")
			}

			v := d.d.state.vault
			if err := v.blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
				t.Fatal(err)
			}
			for profile, name := range map[string]string{"app": "bob.brown", "plain": "twin"} {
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
			if got := d.signIns(t); got != petroSignsIn {
				t.Errorf("after a restart: %s", got)
			}
			d.sync(t)
			if got := d.signIns(t); got != petroSignsIn {
				t.Errorf("after a restart and a sync: %s", got)
			}
			d.two.remove(t, twinDN)
			d.syncProfile(t, "plain")
			if got := d.signIns(t); got != bothSignIn {
				t.Errorf("with a key in one place: %s", got)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts after: %+v", told)
			}
		})
	}
}

// TestStage38o_NoMomentWithTwo: a copy that brings a key another place has is
// closed for the person before it is served, and the other copy is closed by
// then: there is no moment in which the key opens both.
func TestStage38o_NoMomentWithTwo(t *testing.T) {
	d := startTwoDirs(t, "generic")
	d.two.upsert(t, d.twinOf(t))
	d.syncProfile(t, "plain")
	v, key := d.d.state.vault, d.bobKey(t)
	open := func(data any) bool {
		a, ok := vdir.ReplicaHolder(data, key)
		return ok && a.Key() == key
	}
	nobody := func(string) bool { return false }
	app, _ := d.d.copyOf("app")
	fresh, _ := d.d.copyOf("plain")
	app, _ = vdir.ShareKeys(app, nobody)
	fresh, _ = vdir.ShareKeys(fresh, nobody)
	if !open(app) || !open(fresh) {
		t.Fatal("the copies are not as a directory gives them: the test proves nothing")
	}
	for _, sp := range d.d.profiles {
		if sp.name == "app" {
			sp.cache.replica.Revise(func(any) (any, bool) { return app, true })
		}
	}
	asked := 0
	v.places.publisher("two")(fresh, func(data any) {
		asked++
		if open(data) {
			t.Error("the new copy opens the records for a moment")
		}
		if app, _ := d.d.copyOf("app"); open(app) {
			t.Error("the other copy opens the records while the new one is put into use")
		}
	})
	if asked != 1 {
		t.Errorf("the copy was put into use %d times", asked)
	}

	// Where else an entry stands is asked of its own directory alone.
	alice := d.keyOf(t, "generic", aliceDN)
	if got := v.places.elsewhere("plain", "ad", alice); !slices.Equal(got, []string{aliceDN}) {
		t.Errorf("alice.adams in another application of her directory: %q", got)
	}
	for _, c := range [][2]string{{"plain", "two"}, {"app", "ad"}} {
		if got := v.places.elsewhere(c[0], c[1], alice); len(got) != 0 {
			t.Errorf("alice.adams asked for by %s of %s: %q", c[0], c[1], got)
		}
	}
}

// TestStage38o_TwiceInOneDirectory is TESTING.md 674: two entries of one
// directory with one key are kept out like those of two directories.
func TestStage38o_TwiceInOneDirectory(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			d := startTwoDirs(t, kind)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.setOwnPassword(t, "petro.new", petrosOwn)
			d.upsert(t, d.twinOf(t))
			d.syncProfile(t, "app")
			if got := d.signIns(t); got != petroSignsIn {
				t.Errorf("with one key: %s", got)
			}
			d.told(t, "ad", "bob.brown", "twin")
			d.remove(t, twinDN)
			d.syncProfile(t, "app")
			if got := d.signIns(t); got != bothSignIn {
				t.Errorf("with a key in one place: %s", got)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts after: %+v", told)
			}
		})
	}
}

// TestStage38f_TwoDirectories_OnePerson is TESTING.md 674: two sections with
// a server in common are one directory, and a person of both is one person.
func TestStage38f_TwoDirectories_OnePerson(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			d := startTwoDirs(t, kind)
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			d.reloadWith(t, func(s string) string { return strings.Replace(s, d.two.dc.URL(), d.dc.URL(), 1) })
			d.sync(t)
			if err := errors.Join(d.userBind(t, "bob.brown", bobsOwn), d.plainBind(t, "bob.brown", bobsOwn)); err != nil {
				t.Error(err)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts: %+v", told)
			}
		})
	}
}

// TestStage38f_TwoDirectories_WithoutCopy is TESTING.md 674: an application
// that keeps no copy of the second directory reads the person at the sign-in.
// The one with the key of somebody else is refused at once, and then that
// person is kept out too.
func TestStage38f_TwoDirectories_WithoutCopy(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			twoDirsEnv(t, kind)
			t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "upstream")
			d := &twoDirs{two: otherPeople(t, "two"), kind: kind}
			d.running = startDaemonApp(t, newStoreKeys(t).fileTOML()+secondUpstream(kind, d.two.dc.URL()), "auth = \"local\"\n"+replicaApp)
			d.genericUsers(t)
			d.syncProfile(t, "app")
			d.setOwnPassword(t, "bob.brown", bobsOwn)
			if err := d.plainBind(t, "petro.new", "alice.adams-pass"); err != nil { // of the entry in the second directory
				t.Fatal(err)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Fatalf("with a key for each: %+v", told)
			}
			d.two.upsert(t, d.twinOf(t))
			if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
				t.Errorf("nobody asked for the other entry yet: %v", err)
			}
			if err := d.plainBind(t, "twin", "twin-pass"); err == nil {
				t.Error("the other entry with the key signs in")
			}
			if err := d.userBind(t, "bob.brown", bobsOwn); err == nil {
				t.Error("the person signs in while another entry with the key is known")
			}
			d.told(t, "ad, two", "bob.brown", "twin")
		})
	}
}

// admin reports whether an entry has a role in the admin panel.
func (d *twoDirs) admin(t *testing.T, cn string) bool {
	t.Helper()
	admins, err := d.controller().Admins()
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(admins, func(a webapi.Admin) bool { return strings.HasPrefix(a.Account, cn+",") })
}

// TestStage38f_TwoDirectories_Administrator: an administrator whose key an
// entry of the other directory has too has no role until the key stands in
// one place, whether or not an application has him; the records stay.
func TestStage38f_TwoDirectories_Administrator(t *testing.T) {
	for _, where := range []string{"application", "selection"} {
		t.Run(where, func(t *testing.T) {
			twoDirsEnv(t, "generic")
			t.Setenv("ALDAP_WEB_ADMIN_UPSTREAM", "ad")
			if where == "selection" {
				t.Setenv("ALDAP_PROFILE_APP_FILTER", "(&(objectClass=user)(!(uid=bob.brown)))")
			}
			web, _, _ := webTOML(t, freePort(t))
			d := &twoDirs{two: otherPeople(t, "two"), kind: "generic"}
			d.running = startDaemonApp(t, web+pageGroups+newStoreKeys(t).fileTOML()+secondUpstream("generic", d.two.dc.URL())+plainReplica, "auth = \"local\"\n"+replicaApp)
			d.genericUsers(t)
			d.setDirAttr(t, "CN=Directors,CN=Users,DC=test,DC=aldap", "member", bobDN)
			d.sync(t)
			v := d.d.state.vault
			v.adminKick <- struct{}{}
			waitFor(t, func() bool { return d.admin(t, "CN=Bob Brown") })
			key := d.bobKey(t)
			bob := vault.Account{Key: key, Name: "bob.brown", Names: []string{"bob.brown"}}
			if err := v.pw.SetPassword(t.Context(), bob, []byte(bobsOwn), vault.ViaLink); err != nil {
				t.Fatal(err)
			}
			if !hasKey(t, v.st, store.BucketAdmins, key) {
				t.Fatal("the selection is not in the store")
			}
			// What the admin panel keeps for him: a role that is back finds it.
			if err := errors.Join(v.st.Put(store.BucketConsolePasswords, key, []byte("{}")), v.cfgs.MarkSeen(key, "intro"),
				v.st.Put(store.BucketConsoleConfig, "draft/"+key, []byte(`{"account":"`+key+`","name":"bob.brown","values":{"log.level":"\"info\""}}`))); err != nil {
				t.Fatal(err)
			}

			d.two.upsert(t, d.twinOf(t))
			d.syncProfile(t, "plain")
			if d.admin(t, "CN=Bob Brown") {
				t.Error("an administrator by the key of two entries")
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
			if !hasKey(t, v.st, store.BucketPasswords, key) {
				t.Error("the records are gone")
			}
			d.told(t, "ad, two", "bob.brown", "twin")

			d.two.remove(t, twinDN)
			d.syncProfile(t, "plain")
			if !d.admin(t, "CN=Bob Brown") {
				t.Error("no role with a key in one place")
			}
		})
	}
}

// TestStage38o_DirectoriesChange is TESTING.md 670 and 685: whatever happens to
// the directories of the configuration, by a reload, by a restart or together
// with a former copy of the store, a person has the own records and nobody
// else's, and has them again as soon as the directory of the person is back.
func TestStage38o_DirectoriesChange(t *testing.T) {
	const nobody = ""
	// The configuration is read again by the running core or by a new one,
	// which may have a copy of the store made before every change.
	const byReload, byRestart, byRestore = "reload", "restart", "restore"
	ways := []struct{ how, kind string }{{byReload, "ad"}, {byReload, "generic"}, {byRestart, "generic"}, {byRestore, "ad"}}
	type step struct {
		name string
		edit func(d *twoDirs, s string) string
		env  string // ALDAP_PROFILE_PLAIN_UPSTREAM
		want string
		// waits: the third directory brought two people with names that have
		// records, and an administrator decides about them (SPEC §50.3).
		waits bool
	}
	withoutTwo := func(_ *twoDirs, s string) string {
		before, after, ok := strings.Cut(s, "[upstream.two]")
		if !ok {
			return s
		}
		_, rest, _ := strings.Cut(after, "audit_service_account = false\n")
		return before + rest
	}
	swap := func(a, b string) func(s string) string {
		return strings.NewReplacer(a, b, b, a).Replace
	}
	for name, steps := range map[string][]step{
		"the second one is removed and comes back": {
			{"removed", withoutTwo, "ad", bobSignsIn + ", bob.brown in plain with bob's", false},
			{"back", func(d *twoDirs, s string) string { return s + secondUpstream(d.kind, d.two.dc.URL()) }, "two", bothSignIn, false},
		},
		"both change their names": {
			{"changed", func(d *twoDirs, s string) string { return swap(d.dc.URL(), d.two.dc.URL())(s) }, "two", "petro.new in app with petro's, bob.brown in plain with bob's", false},
			{"changed back", func(d *twoDirs, s string) string { return swap(d.dc.URL(), d.two.dc.URL())(s) }, "two", bothSignIn, false},
		},
		"the name goes to the other one": {
			{"first one removed, its name given", func(d *twoDirs, s string) string {
				return strings.Replace(withoutTwo(d, s), d.dc.URL(), d.two.dc.URL(), 1)
			}, "ad", "petro.new in app with petro's, " + petroSignsIn, false},
			{"back", func(d *twoDirs, s string) string {
				return strings.Replace(s, d.two.dc.URL(), d.dc.URL(), 1) + secondUpstream(d.kind, d.two.dc.URL())
			}, "two", bothSignIn, false},
		},
		"another one takes the place": {
			{"replaced", func(d *twoDirs, s string) string {
				return strings.Replace(s, d.two.dc.URL(), os.Getenv("TEST_THIRD_URL"), 1)
			}, "two", bobSignsIn, true},
			{"both replaced", func(d *twoDirs, s string) string { return strings.Replace(s, d.dc.URL(), d.two.dc.URL(), 1) }, "two", "petro.new in app with petro's", true},
			{"back", func(d *twoDirs, s string) string {
				return strings.NewReplacer(d.two.dc.URL(), d.dc.URL(), os.Getenv("TEST_THIRD_URL"), d.two.dc.URL()).Replace(s)
			}, "two", bothSignIn, true},
		},
		"the first one is not there": {
			{"replaced", func(d *twoDirs, s string) string {
				return strings.Replace(s, d.dc.URL(), os.Getenv("TEST_THIRD_URL"), 1)
			}, "two", petroSignsIn, true},
			{"restarted", nil, "two", petroSignsIn, true},
			{"back", func(d *twoDirs, s string) string {
				return strings.Replace(s, os.Getenv("TEST_THIRD_URL"), d.dc.URL(), 1)
			}, "two", bothSignIn, true},
		},
	} {
		for _, w := range ways {
			t.Run(name+"/"+w.how+"/"+w.kind, func(t *testing.T) {
				d := startTwoDirs(t, w.kind)
				third := otherPeople(t, "third") // has a petro.new of its own
				t.Setenv("TEST_THIRD_URL", third.dc.URL())
				d.setOwnPassword(t, "bob.brown", bobsOwn)
				d.setOwnPassword(t, "petro.new", petrosOwn)
				if got := d.signIns(t); got != bothSignIn {
					t.Fatalf("before: %s", got)
				}
				var backup []byte
				if w.how == byRestore {
					backup = backupOf(t, d.running).Bytes()
				}
				for _, s := range steps {
					t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", s.env)
					if w.how == byReload && s.edit != nil {
						d.reloadWith(t, func(toml string) string { return s.edit(d, toml) })
					} else {
						d.stopDaemon()
						if s.edit != nil {
							d.rewrite(t, func(toml string) string { return s.edit(d, toml) })
						}
						if w.how == byRestore {
							d.restoreStore(t, backup)
						}
						d.running = d.back(t)
					}
					d.sync(t)
					if got := d.signIns(t); got != s.want || got == nobody {
						t.Errorf("%s: %q, want %q", s.name, got, s.want)
					}
					// The former copy knows nothing of a third directory that is
					// not there any more.
					waits := s.waits && (w.how != byRestore || s.name != "back")
					// The copies of another directory lack everybody of the one
					// before, which is an alert of its own (SPEC §17.3).
					if told := slices.DeleteFunc(d.recordAlerts(), func(a api.Alert) bool { return a.Reason == api.RecordsCopyLoss }); len(told) != 0 && !waits ||
						waits && (len(told) != 1 || told[0].Reason != api.RecordsNameHeld || !slices.Equal(told[0].Names, []string{"petro.new", "third.bob.brown"})) {
						t.Errorf("%s: alerts %+v", s.name, told)
					}
				}
				list, err := d.d.state.vault.st.Keys(store.BucketPasswords)
				want := []string{d.bobKey(t), d.two.keyOf(t, w.kind, petroDN)}
				slices.Sort(list)
				slices.Sort(want)
				if err != nil || !slices.Equal(list, want) {
					t.Errorf("passwords under %v, want %v: %v", list, want, err)
				}
			})
		}
	}
}

// TestStage38o_KeyFollowsThePerson is TESTING.md 669: the records of a person
// stay those of the person whatever the directory changes but the identifier,
// written in any case, and whatever copy of the store is put back.
func TestStage38o_KeyFollowsThePerson(t *testing.T) {
	d := startTwoDirs(t, "generic")
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	key := d.bobKey(t)
	signsIn := func(when, name string) {
		t.Helper()
		d.syncProfile(t, "app")
		if err := d.userBind(t, name, bobsOwn); err != nil {
			t.Errorf("%s: %v", when, err)
		}
		if a := d.copied(t, "app", name); a.Key() != key {
			t.Errorf("%s: the key %s, want %s", when, a.Key(), key)
		}
	}
	signsIn("at first", "bob.brown")
	dir := d.d.state.vault.cfg.Dir
	d.stopDaemon()
	early := filepath.Join(t.TempDir(), "store")
	if err := os.CopyFS(early, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	d.running = d.back(t)
	d.renameBob(t, "CN=Bob Brown-Reed,OU=Branch,DC=test,DC=aldap")
	signsIn("renamed and moved", "bob.brown")
	const dn = "CN=Bob Brown-Reed,OU=Branch,DC=test,DC=aldap"
	for a, v := range map[string]string{"uid": "bob.reed", "sAMAccountName": "bob.reed", "mail": "bob.reed@test.aldap", "userPrincipalName": "bob.reed@test.aldap"} {
		d.setDirAttr(t, dn, a, v)
	}
	signsIn("another login", "bob.reed")
	d.setDirAttr(t, dn, "entryUUID", strings.ToUpper(d.dc.Dir.Lookup(dn).First("entryUUID")))
	signsIn("the identifier in capitals", "bob.reed")
	d.reloadWith(t, func(s string) string {
		return strings.Replace(s, `base_dn = "DC=test,DC=aldap"`, `base_dn = "OU=Branch,DC=test,DC=aldap"`, 1)
	})
	signsIn("another base_dn", "bob.reed")
	d.stopDaemon()
	d.running = d.back(t)
	signsIn("after a restart", "bob.reed")

	// A copy of the store from before all that is put back. The files are
	// replaced one by one: nothing is deleted.
	d.setOwnPassword(t, "bob.reed", "S3CR3T-later-Passw0rd-b38")
	d.stopDaemon()
	files, err := os.ReadDir(early)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.IsDir() {
			continue // the list of breached passwords
		}
		b, err := os.ReadFile(filepath.Join(early, f.Name()))
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, f.Name()), b, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	d.running = d.back(t)
	signsIn("with an old copy of the store", "bob.reed")
	if identity.UUIDKey(strings.ToLower(d.dc.Dir.Lookup(dn).First("entryUUID"))) != key {
		t.Error("the key is not that of the identifier")
	}
}
