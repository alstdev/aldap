//go:build integration

package main

// Whose the records under a key are after more than one change of the
// directories in the configuration, in one step or one after another, when
// the directories give nothing that names an entry for good (SPEC §16.1).
// The people are made up.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

// oneLogin are two directories whose people have one login; with together
// they have one record key too.
func oneLogin(t *testing.T, together bool) *twoDirs {
	t.Helper()
	d := startTwoDirs(t)
	d.setOwnPassword(t, "bob.brown", bobsOwn)
	d.login(t, "bob.brown")
	if together {
		d.number(t, bobKeyValue)
	}
	d.syncProfile(t, "plain")
	if d.opens(t, "bob.brown") {
		t.Fatal("before: the password of the first opens the second")
	}
	return d
}

// refused checks that the person of the second directory gets nothing of
// bob.brown, now and once the records left the key, and that this is told.
func (d *twoDirs) refused(t *testing.T) {
	t.Helper()
	if d.opens(t, "bob.brown") {
		t.Error("the password of bob.brown opens the application of the person of another directory")
	}
	d.aside(t)
	if d.opens(t, "bob.brown") {
		t.Error("after the records left the key: the password of bob.brown opens the application")
	}
	if len(d.recordAlerts()) == 0 {
		t.Error("no alert")
	}
}

// secondAs gives the second directory the name of the first one.
func secondAs(t *testing.T, name string) func(string) string {
	t.Helper()
	unsetenv(t, "ALDAP_UPSTREAM_TWO_KIND")
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", name)
	return func(s string) string { return strings.ReplaceAll(s, "[upstream.two]", "[upstream."+name+"]") }
}

func unsetenv(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSharedKey_NameTaken (N127): the directory of the owner is taken out,
// and the other one gets its name in the same step.
func TestSharedKey_NameTaken(t *testing.T) {
	for _, together := range []bool{true, false} {
		t.Run(map[bool]string{true: "both had the key", false: "the key comes later"}[together], func(t *testing.T) {
			d := oneLogin(t, together)
			first, second := withoutFirst(t), secondAs(t, "ad")
			d.changed(t, func(s string) string { return second(first(s)) })
			if !together {
				d.number(t, bobKeyValue)
			}
			d.refused(t)
			d.toldOf(t, "bob.brown (ad), bob.brown (ad, "+strings.TrimPrefix(d.dc.URL(), "ldap://")+")")
		})
	}
}

// TestSharedKey_AnotherLater (N127): the directory of the owner is taken
// out, and the core runs without it. A directory that comes after that is
// another one, whatever its name.
func TestSharedKey_AnotherLater(t *testing.T) {
	for _, name := range []string{"three", "ad"} {
		t.Run(name, func(t *testing.T) {
			d := oneLogin(t, false)
			d.changed(t, withoutFirst(t))
			d.two = &running{dc: testdir.StartFixture(t)}
			d.peopleOfTwo(t)
			d.login(t, "bob.brown")
			d.two.setDirAttr(t, petroDN, "employeeNumber", bobKeyValue)
			t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", name)
			d.changed(t, func(s string) string {
				up := secondUpstream(d.two.dc.URL())
				i, j := strings.Index(up, "[upstream.two]"), strings.Index(up, "[profile.plain.cache]")
				return s + strings.ReplaceAll(up[i:j], "[upstream.two]", "[upstream."+name+"]")
			})
			d.refused(t)
		})
	}
}

// TestSharedKey_RenamedAndOtherRemoved: the directory of the owner gets
// another name, and the other one is taken out in the same step. The server
// is the same, so the records stay with their person.
func TestSharedKey_RenamedAndOtherRemoved(t *testing.T) {
	d := oneLogin(t, false)
	t.Setenv("ALDAP_UPSTREAM_CORP_KIND", "generic")
	t.Setenv("ALDAP_UPSTREAM_CORP_ID_ATTRIBUTE", "employeeNumber")
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", "corp")
	unsetenv(t, "ALDAP_UPSTREAM_AD_KIND", "ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "ALDAP_UPSTREAM_TWO_KIND")
	d.changed(t, func(s string) string {
		s = strings.NewReplacer("[upstream.ad]", "[upstream.corp]", "[upstream.ad.", "[upstream.corp.", `upstream = "ad"`, `upstream = "corp"`).Replace(s)
		i, j := strings.Index(s, "[upstream.two]"), strings.Index(s, "[profile.plain.cache]")
		return s[:i] + s[j:]
	})
	waitFor(t, func() bool { return copySynced(d.controller(), "app") })
	d.syncProfile(t, "app")
	d.settled(t)
	if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("bob.brown of the renamed directory: %v", err)
	}
	if told := d.recordAlerts(); len(told) != 0 {
		t.Errorf("alerts: %+v", told)
	}
}

// TestSharedKey_NamesChanged (N127): the two directories change their names
// in one step. Each person keeps the own records and gets none of the other.
func TestSharedKey_NamesChanged(t *testing.T) {
	d := oneLogin(t, false)
	t.Setenv("ALDAP_UPSTREAM_TWO_KIND", "generic")
	t.Setenv("ALDAP_UPSTREAM_TWO_ID_ATTRIBUTE", "employeeNumber")
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", "ad")
	d.changed(t, func(s string) string {
		s = strings.NewReplacer("[upstream.ad]", "[upstream.two]", "[upstream.ad.", "[upstream.two.", "[upstream.two]", "[upstream.ad]").Replace(s)
		i := strings.Index(s, "[profile.app]")
		return s[:i] + strings.Replace(s[i:], `upstream = "ad"`, `upstream = "two"`, 1)
	})
	waitFor(t, func() bool { return copySynced(d.controller(), "app") })
	d.sync(t)
	if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("bob.brown of the first directory: %v", err)
	}
	if d.opens(t, "bob.brown") {
		t.Error("the password of bob.brown opens the application of the other directory")
	}
	if told := d.recordAlerts(); len(told) != 0 {
		t.Errorf("alerts: %+v", told)
	}
}

// formerNotes is the form of the notes of a former version: with the
// directories beside (0.118.1 to 0.119.2) or without. The note of bob.brown
// gets the DN dn when the entry got another one since then; only is the
// directory whose people were noted ("": all). With list the list of the
// directories stays: the former version ran after this one.
type formerNotes struct {
	beside, list bool
	dn, only     string
}

// asBefore writes the notes in the form of a former version.
func (r *running) asBefore(t *testing.T, f formerNotes) {
	t.Helper()
	v := r.d.state.vault
	v.shared.mu.Lock()
	defer v.shared.mu.Unlock()
	puts, drops := map[string][]byte{}, []string(nil)
	if !f.list {
		drops = append(drops, dirsKey)
	}
	for key, o := range v.shared.owners {
		if o.Dir == 0 {
			t.Errorf("a note without its directory: %+v", o)
		}
		if f.only != "" && o.Upstream != f.only {
			drops = append(drops, ownerPrefix+key)
			continue
		}
		o.Dir = 0
		if f.dn != "" && o.Name == "bob.brown" && o.Upstream == "ad" {
			o.DN = dirstate.AccountKey("", f.dn)
		}
		if f.beside {
			o.Beside = []string{map[string]string{"ad": "two", "two": "ad"}[o.Upstream]}
		}
		raw, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		puts[ownerPrefix+key] = raw
	}
	if _, ok := puts[ownerPrefix+dirstate.IDKey(bobKeyValue)]; !ok {
		t.Fatal("no note of bob.brown")
	}
	if err := v.st.Update(store.BucketSettings, puts, drops); err != nil {
		t.Fatal(err)
	}
}

// TestSharedKey_FormerNotes (N127): the notes are those of a former version.
// The directory of the owner is taken out, or the other one gets its name
// too, in the same step as the update; or nothing changes.
func TestSharedKey_FormerNotes(t *testing.T) {
	for _, c := range []struct {
		name                  string
		beside, removed, take bool
	}{
		{"0.118.0, removed", false, true, false},
		{"0.118.0, removed, its name taken", false, true, true},
		{"0.119.2, removed", true, true, false},
		{"0.119.2, removed, its name taken", true, true, true},
		{"0.118.0, nothing changed", false, false, false},
		{"0.119.2, nothing changed", true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := oneLogin(t, false)
			f := formerNotes{beside: c.beside}
			if !c.removed {
				f.dn = bobMoved
			}
			d.asBefore(t, f)
			change := func(s string) string { return s }
			if c.removed {
				change = withoutFirst(t)
			}
			if c.take {
				first, second := change, secondAs(t, "ad")
				change = func(s string) string { return second(first(s)) }
			}
			d.changed(t, change)
			if c.removed {
				d.number(t, bobKeyValue)
				d.refused(t)
				return
			}
			waitFor(t, func() bool { return copySynced(d.controller(), "app") })
			d.sync(t)
			if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
				t.Errorf("bob.brown after the update: %v", err)
			}
			if told := d.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts: %+v", told)
			}
		})
	}
}

// TestSharedKey_FormerNoteBlock (N127): the note is of a former version, the
// other directory left with the update, another setting changed too, and the
// blocked person got another DN after the note. Nobody can tell whose the
// records are: they go to nobody, and the block holds.
func TestSharedKey_FormerNoteBlock(t *testing.T) {
	d := oneLogin(t, false)
	v := d.d.state.vault
	key := dirstate.IDKey(bobKeyValue)
	if err := v.blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	d.renameBob(t, bobMoved)
	d.syncProfile(t, "app")
	d.asBefore(t, formerNotes{beside: true, dn: bobDN})
	t.Setenv("ALDAP_PROFILE_PLAIN_UPSTREAM", "ad")
	unsetenv(t, "ALDAP_UPSTREAM_TWO_KIND")
	d.changed(t, func(s string) string {
		i, j := strings.Index(s, "[upstream.two]"), strings.Index(s, "[profile.plain.cache]")
		return strings.ReplaceAll(s[:i]+s[j:], `sync_interval = "1h"`, `sync_interval = "2h"`)
	})
	waitFor(t, func() bool { return copySynced(d.controller(), "app") })
	eventually(t, "the password leaves the key", func() bool { return len(d.recordAlerts()) > 0 })
	d.syncProfile(t, "app")
	if bob := d.copied(t, "app", "bob.brown"); !d.d.state.vault.blocks.BlockedAccount(&bob) {
		t.Errorf("the block does not hold: %+v", bob)
	}
}

// TestSharedKey_NoNotes: the store is of a version before 0.115.0, without
// notes, or the notes alone are not there; the block tells whose the records
// are. Nothing changed but the DN of the person since the block: the records
// stay.
func TestSharedKey_NoNotes(t *testing.T) {
	for _, list := range []bool{false, true} {
		t.Run(map[bool]string{false: "before 0.115.0", true: "with the list"}[list], func(t *testing.T) { noNotes(t, list) })
	}
}

// withoutNotes removes the notes from the store, and the list of the
// directories too unless it stays.
func (d *twoDirs) withoutNotes(t *testing.T, list bool) {
	t.Helper()
	v := d.d.state.vault
	v.shared.mu.Lock()
	defer v.shared.mu.Unlock()
	drops := make([]string, 0, len(v.shared.owners)+1)
	if !list {
		drops = append(drops, dirsKey)
	}
	for key := range v.shared.owners {
		drops = append(drops, ownerPrefix+key)
	}
	if err := v.st.Update(store.BucketSettings, nil, drops); err != nil {
		t.Fatal(err)
	}
}

// TestSharedKey_NoNotes_NameTaken (N127): the store is of a version before
// 0.115.0, and the other directory gets the name of the one of the owner,
// which is taken out, in the same step. The person there has the login, the
// DN and the key: the password goes to nobody, and the block, which nobody can
// tell whose it is with one DN, holds until it is lifted.
func TestSharedKey_NoNotes_NameTaken(t *testing.T) {
	d := sameDN(t)
	if err := d.d.state.vault.blocks.Set(dirstate.Block{Key: dirstate.IDKey(bobKeyValue), Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	d.withoutNotes(t, false)
	first, second := withoutFirst(t), secondAs(t, "ad")
	d.changed(t, func(s string) string { return second(first(s)) })
	d.two.setDirAttr(t, bobDN, "employeeNumber", bobKeyValue)
	d.syncProfile(t, "plain")
	eventually(t, "the alert about the records", func() bool { return len(d.recordAlerts()) > 0 })
	v := d.d.state.vault
	if hers := d.copied(t, "plain", "bob.brown"); !v.blocks.BlockedAccount(&hers) {
		t.Error("the block does not hold")
	}
	if err := v.blocks.Remove(dirstate.IDKey(bobKeyValue), "", "admin"); err != nil {
		t.Fatal(err)
	}
	if d.syncProfile(t, "plain"); d.opens(t, "bob.brown") {
		t.Error("the password of bob.brown opens the application of the person of another directory")
	}
}

func noNotes(t *testing.T, list bool) {
	t.Helper()
	d := oneLogin(t, false)
	v := d.d.state.vault
	key := dirstate.IDKey(bobKeyValue)
	if err := v.blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobMoved, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	d.withoutNotes(t, list)
	d.changed(t, func(s string) string { return s })
	waitFor(t, func() bool { return copySynced(d.controller(), "app") })
	d.sync(t)
	v = d.d.state.vault
	if bob := d.copied(t, "app", "bob.brown"); !v.blocks.BlockedAccount(&bob) {
		t.Errorf("the block does not hold: %+v", bob)
	}
	if err := v.blocks.Remove(key, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("bob.brown after the update: %v", err)
	}
	if told := d.recordAlerts(); len(told) != 0 {
		t.Errorf("alerts: %+v", told)
	}
}

// TestSharedKey_NameTaken_Block (N127): the block of the owner stays a block
// of that person when another directory gets the name: it does not become one
// of the person who has the DN there, and the one who has the key is free.
func TestSharedKey_NameTaken_Block(t *testing.T) {
	d := oneLogin(t, false)
	if err := d.d.state.vault.blocks.Set(dirstate.Block{Key: dirstate.IDKey(bobKeyValue), Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	first, second := withoutFirst(t), secondAs(t, "ad")
	d.changed(t, func(s string) string { return second(first(s)) })
	d.number(t, bobKeyValue)
	d.aside(t)
	d.syncProfile(t, "plain")
	v := d.d.state.vault
	if list, err := v.blocks.List(); err != nil || len(list) != 1 || list[0].Account != "bob.brown" {
		t.Errorf("blocks: %+v, %v", list, err)
	}
	if hers := d.copied(t, "plain", "bob.brown"); hers.DN != petroDN || v.blocks.BlockedAccount(&hers) {
		t.Errorf("the person of the other directory is blocked: %+v", hers)
	}
}
