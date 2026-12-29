package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/store"
)

// dirPlacesOf reads places written as "server" or "server server/base".
func dirPlacesOf(now map[string]string) map[string]dirPlace {
	out := map[string]dirPlace{}
	for name, text := range now {
		servers, base, ok := strings.Cut(text, "/")
		if !ok {
			base = "dc=example,dc=net"
		}
		out[name] = dirPlace{Servers: strings.Fields(servers), Base: base}
	}
	return out
}

func listOf(was []keyDir, now map[string]string) []keyDir {
	return followDirs(was, dirPlacesOf(now), true)
}

// stateOf is the state of a configuration that comes after the list was.
func stateOf(was []keyDir, now map[string]string) *sharedState {
	st := &sharedState{several: len(now) > 1, places: dirPlacesOf(now), generic: map[string]bool{}, same: map[[2]string]bool{}}
	for a, p := range st.places {
		st.generic[a] = true
		for b, o := range st.places {
			st.same[[2]string{a, b}] = p.near(&o)
		}
	}
	st.dirs = followDirs(was, st.places, true)
	return st
}

// TestFollowDirs (N127): which directory is which after one or more changes
// of the configuration. The numbers are those of the first configuration.
func TestFollowDirs(t *testing.T) {
	type conf = map[string]string
	two := conf{"ad": "s1", "two": "s2"} // ad is 1, two is 2
	for _, c := range []struct {
		name  string
		confs []conf
		want  string
	}{
		{"nothing changed", []conf{two, two}, "ad=1 two=2"},
		{"one is new", []conf{two, {"ad": "s1", "two": "s2", "three": "s3"}}, "ad=1 three=3 two=2"},
		{"removed", []conf{two, {"two": "s2"}}, "two=2 -ad=1"},
		{"removed and back", []conf{two, {"two": "s2"}, two}, "ad=1 two=2"},
		{"removed and back under another name", []conf{two, {"two": "s2"}, {"corp": "s1", "two": "s2"}}, "corp=1 two=2"},
		{"removed, another one comes later", []conf{two, {"two": "s2"}, {"new": "s3", "two": "s2"}}, "new=3 two=2 -ad=1"},
		{"removed, another one gets its name later", []conf{two, {"two": "s2"}, {"ad": "s3", "two": "s2"}}, "ad=3 two=2 -ad=1"},
		{"renamed", []conf{two, {"corp": "s1", "two": "s2"}}, "corp=1 two=2"},
		{"renamed, the other one removed", []conf{two, {"corp": "s1"}}, "corp=1 -two=2"},
		{"renamed, a new one gets its name", []conf{two, {"corp": "s1", "ad": "s3", "two": "s2"}}, "ad=3 corp=1 two=2"},
		{"both renamed", []conf{two, {"corp": "s1", "new": "s2"}}, "corp=1 new=2"},
		{"the names changed places", []conf{two, {"ad": "s2", "two": "s1"}}, "ad=2 two=1"},
		{"removed, the other one gets its name", []conf{two, {"ad": "s2"}}, "ad=2 -ad=1"},
		{"the other one gets its name, a new one the name of the other", []conf{two, {"ad": "s2", "two": "s3"}}, "ad=2 two=3 -ad=1"},
		{"a new server", []conf{two, {"ad": "s3", "two": "s2"}}, "ad=1 two=2"},
		{"a new server, then another name", []conf{two, {"ad": "s3", "two": "s2"}, {"corp": "s3", "two": "s2"}}, "corp=1 two=2"},
		{"new servers of both", []conf{two, {"ad": "s3", "two": "s4"}}, "ad=1 two=2"},
		{"one server more, then without the first", []conf{two, {"ad": "s1 s5", "two": "s2"}, {"corp": "s5", "two": "s2"}}, "corp=1 two=2"},
		{"a new server while the other one is removed", []conf{two, {"ad": "s3"}}, "ad=3 -ad=1 -two=2"},
		{"a wrong address, put right", []conf{two, {"ad": "s9", "two": "s2"}, two}, "ad=1 two=2"},
		{"a wrong address while the other one is removed, put right", []conf{two, {"ad": "s9"}, two}, "ad=1 two=2 -ad=3"},
		{"another name and a new server at once", []conf{two, {"corp": "s3", "two": "s2"}}, "corp=3 two=2 -ad=1"},
		{"ad becomes a second name of two", []conf{two, {"ad": "s2", "two": "s2"}}, "ad=3 two=2 -ad=1"},
		{"ad becomes a part of two", []conf{two, {"ad": "s2/ou=x,dc=example,dc=net", "two": "s2"}}, "ad=3 two=2 -ad=1"},
		{"ad becomes a part of one that was removed", []conf{two, {"ad": "s1"}, {"ad": "s2/ou=x,dc=example,dc=net"}}, "ad=3 -ad=1 -two=2"},
		{"ad moves to the server of two, to another tree", []conf{two, {"ad": "s2/dc=example,dc=org", "two": "s2"}}, "ad=1 two=2"},
		{"another root on the same server", []conf{two, {"ad": "s1/dc=example,dc=org", "two": "s2"}}, "ad=1 two=2"},
		{"two trees of one server", []conf{{"ad": "s1/dc=a", "two": "s1/dc=b"}, {"ad": "s1/dc=b"}}, "ad=2 -ad=1"},
		{"two trees of one server change names", []conf{{"ad": "s1/dc=a", "two": "s1/dc=b"}, {"ad": "s1/dc=b", "two": "s1/dc=a"}}, "ad=2 two=1"},
		{"one of two names of a directory removed, the other name changes", []conf{{"ad": "s1", "alias": "s1"}, {"ad": "s1"}, {"corp": "s1"}}, "corp=1 -alias=2"},
		{"removed, a new server of the one that stays later", []conf{two, {"ad": "s1"}, {"ad": "s3"}}, "ad=1 -two=2"},
		{"removed, its name taken, a new server of a third one", []conf{{"ad": "s1", "three": "s3", "two": "s2"}, {"ad": "s2", "three": "s9"}}, "ad=3 three=4 -ad=1 -three=2"},
		{"all removed", []conf{two, {}}, "-ad=1 -two=2"},
		{"all removed, one back", []conf{two, {}, {"two": "s2"}}, "two=2 -ad=1"},
	} {
		var list []keyDir
		for _, now := range c.confs {
			list = listOf(list, now)
			if again := listOf(list, now); !slices.EqualFunc(list, again, func(a, b keyDir) bool { return a.equal(&b) }) {
				t.Errorf("%s: a second look at one configuration changes the list: %+v, %+v", c.name, list, again)
			}
		}
		var here, gone []string
		for _, d := range list {
			if text := fmt.Sprintf("%s=%d", d.Name, d.ID); d.Gone {
				gone = append(gone, "-"+text)
			} else {
				here = append(here, text)
			}
		}
		slices.Sort(here)
		slices.Sort(gone)
		if got := strings.Join(append(here, gone...), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if list := followDirs(nil, nil, true); list == nil {
		t.Error("a list without directories is taken for none")
	}
}

// TestPlaceOf: how the addresses and base_dn are written does not make
// another directory; another root does.
func TestPlaceOf(t *testing.T) {
	place := func(base string, servers ...string) dirPlace {
		return placeOf(&config.Upstream{Servers: servers, BaseDN: base})
	}
	was := place("ou=People,dc=example,dc=net", "ldap://dc1.example.org", "ldap://dc2.example.org")
	for _, c := range []struct {
		name string
		now  dirPlace
		want bool
	}{
		{"the same", place("ou=People,dc=example,dc=net", "ldap://dc1.example.org", "ldap://dc2.example.org"), true},
		{"base_dn with other letters and spaces", place("OU=people, DC=Example, DC=net", "ldap://dc1.example.org"), true},
		{"the servers in another order", place("ou=People,dc=example,dc=net", "ldap://DC2.example.org", "ldap://dc1.example.org"), true},
		{"the port of TLS", place("ou=People,dc=example,dc=net", "ldaps://dc1.example.org:636"), true},
		{"another root", place("dc=example,dc=net", "ldap://dc1.example.org"), false},
		{"another server", place("ou=People,dc=example,dc=net", "ldap://dc3.example.org"), false},
	} {
		if got := was.same(&c.now); got != c.want {
			t.Errorf("%s: one directory: %v, want %v (%+v, %+v)", c.name, got, c.want, was, c.now)
		}
	}
	if again := place("ou=People,dc=example,dc=net", "ldap://dc2.example.org", "ldap://dc1.example.org"); !was.equal(&again) {
		t.Errorf("the order of the servers makes another place: %+v, %+v", was, again)
	}
}

// TestKeyDir_Equal: whatever changes in an entry of the list is written.
func TestKeyDir_Equal(t *testing.T) {
	was := listOf(nil, map[string]string{"ad": "s1"})[0]
	for name, change := range map[string]func(d *keyDir){
		"number":  func(d *keyDir) { d.ID = 2 },
		"name":    func(d *keyDir) { d.Name = "corp" },
		"gone":    func(d *keyDir) { d.Gone = true },
		"servers": func(d *keyDir) { d.Servers = []string{"s2"} },
		"root":    func(d *keyDir) { d.Base = "dc=corp" },
		"maybe":   func(d *keyDir) { d.Maybe = []int{2} },
	} {
		now := was
		if !now.equal(&was) {
			t.Fatal("the same entry is another one")
		}
		if change(&now); now.equal(&was) {
			t.Errorf("another %s is not written", name)
		}
	}
}

// TestSharedKeys_LastRun: the core ran with the directories of the list
// while the store was locked. An entry of a directory that is gone, under
// the name of one that is there, does not make it another configuration.
func TestSharedKeys_LastRun(t *testing.T) {
	st, err := store.Open(newStoreKeys(t).dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := &sharedKeys{v: &vaultState{st: st, log: slog.New(slog.DiscardHandler)}}
	first := map[string]string{"ad": "s1", "two": "s2"}
	s.dirs = listOf(listOf(listOf(nil, map[string]string{"ad": "s3"}), map[string]string{"two": "s2"}), first)
	// The entry that is gone comes last, as it does when its directory was
	// there after the other one.
	slices.Reverse(s.dirs)
	next := stateOf(nil, map[string]string{"ad": "s4", "two": "s2"})
	for _, c := range []struct {
		name string
		ran  map[string]string
		want bool
	}{
		{"with those of the list", first, true},
		{"with others", map[string]string{"ad": "s3", "two": "s2"}, false},
	} {
		s.marked = nil
		s.ranLocked(stateOf(nil, c.ran))
		if s.ran, err = st.Marks(dirsMark); err != nil || len(s.ran) != 1 {
			t.Fatalf("%s: the marks %v, %v", c.name, s.ran, err)
		}
		if got := s.lastRun(next); got != c.want {
			t.Errorf("%s: the last run: %v, want %v", c.name, got, c.want)
		}
		if s.noted(); s.ran != nil {
			t.Errorf("%s: the marks stay", c.name)
		}
	}
}

// TestSharedKeys_Follow: a block tells whose the records are only when no
// version has written the list of the directories, and only of a key without
// a note.
func TestSharedKeys_Follow(t *testing.T) {
	k, key := newStoreKeys(t), dirstate.IDKey("7")
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h1, _ := store.ParseHalf(k.text1)
	h2, _ := store.ParseHalf(k.text2)
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	blocks := dirstate.New(st, dirstate.Options{Logger: log})
	if err := blocks.Load(); err != nil {
		t.Fatal(err)
	}
	if err := blocks.Set(dirstate.Block{Key: key, Account: "bob.brown", DN: bobEntry, Upstream: "two", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	v := &vaultState{st: st, blocks: blocks, log: log, now: time.Now}
	list := listOf(nil, map[string]string{"ad": "s1", "two": "s2"})
	moved := map[string]string{"ad": "s4", "two": "s2"} // ad has another address
	look := func(dirs []keyDir, owners map[string]keyOwner, now map[string]string) *keyView {
		w := &keyView{st: stateOf(nil, now), owners: owners, recorded: map[string]bool{key: true}}
		(&sharedKeys{v: v, dirs: dirs}).follow(w)
		return w
	}
	none := map[string]keyOwner{} // as loadOwners reads it
	if o := look(nil, none, map[string]string{"ad": "s1", "two": "s2"}).owners[key]; o.Upstream != "two" || o.Dir == 0 {
		t.Errorf("the block does not tell whose the records are: %+v", o)
	}
	note := keyOwner{Upstream: "ad", DN: dirstate.AccountKey("", bobEntry), Name: "bob.brown", Beside: []string{"two"}}
	if o := look(nil, map[string]keyOwner{key: note}, map[string]string{"ad": "s1", "two": "s2"}).owners[key]; o.Upstream != "ad" {
		t.Errorf("the block counts more than the note: %+v", o)
	}
	if w := look(list, none, moved); len(w.owners) != 0 || w.st.dirID("ad") != 1 {
		t.Errorf("with the list there the block makes a former note: %+v, %+v", w.owners, w.st.dirs)
	}
	if o, ok := (&sharedKeys{v: v}).leavers(stateOf(list, moved))(key); !ok || o.Dir != 2 {
		t.Errorf("the block tells no number of the directory: %+v", o)
	}

	// The list is written without directories too, and one that does not
	// read leaves the records to nobody.
	s := &sharedKeys{v: v}
	s.loadOwners()
	if err := s.saveOwners(nil, []keyDir{}); err != nil {
		t.Fatal(err)
	}
	if raw, err := st.Get(store.BucketSettings, dirsKey); err != nil || string(raw) != "[]" {
		t.Errorf("the empty list: %q, %v", raw, err)
	}
	if err := st.Put(store.BucketSettings, dirsKey, []byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := st.Put(store.BucketPasswords, key, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	s = &sharedKeys{v: v}
	s.loadOwners()
	if w, due := s.look(stateOf(nil, map[string]string{"ad": "s1", "two": "s2"})); w.complete || len(w.owners) != 0 || len(due) != 0 || !w.recorded[key] {
		t.Errorf("the list does not read, but somebody owns the records: %+v, %+v (records %v)", w.owners, due, w.recorded)
	}
}

// TestStrangerTo_NotKnown: what is not known makes nobody the owner.
func TestStrangerTo_NotKnown(t *testing.T) {
	was := listOf(nil, map[string]string{"ad": "s1"})
	st := stateOf(was, map[string]string{"corp": "s1"})
	bob := dirstate.Account{DN: bobEntry, SAM: "bob.brown"}
	moved := dirstate.Account{DN: "uid=bob,dc=example,dc=net", SAM: "bob.brown"}
	dn := dirstate.AccountKey("", bobEntry)
	for _, c := range []struct {
		name string
		o    keyOwner
		a    dirstate.Account
		want bool
	}{
		{"no login noted, another DN", keyOwner{Upstream: "ad", Dir: 1, DN: dn}, moved, true},
		{"no login noted, the same DN", keyOwner{Upstream: "ad", Dir: 1, DN: dn}, bob, false},
		{"the directory is not known", keyOwner{Upstream: "ad", DN: dn, Name: "bob.brown"}, bob, true},
	} {
		if got := st.strangerTo(&c.o, "corp", &c.a); got != c.want {
			t.Errorf("%s: a stranger: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestKeyOwner_OneServer (N127): two trees of one server; the directory of
// the owner is removed. One DN is one entry of the server, one login is not.
func TestKeyOwner_OneServer(t *testing.T) {
	was := listOf(nil, map[string]string{"ad": "s1/dc=a", "two": "s1/dc=b"})
	for name, now := range map[string]map[string]string{
		"removed":                 {"two": "s1/dc=b"},
		"removed, its name taken": {"ad": "s1/dc=b"},
	} {
		st := stateOf(was, now)
		up := sortedKeys(now)[0]
		o := keyOwner{Upstream: "ad", Dir: 1, DN: dirstate.AccountKey("", "uid=bob,dc=a"), Name: "bob.brown"}
		if !st.strangerTo(&o, up, &dirstate.Account{DN: "uid=bob,dc=b", SAM: "bob.brown"}) {
			t.Errorf("%s: another entry with the login is the owner", name)
		}
		if st.strangerTo(&o, up, &dirstate.Account{DN: "uid=bob,dc=a", SAM: "bob.brown"}) {
			t.Errorf("%s: the same DN of the same server is somebody else", name)
		}
	}
}

// TestKeyOwner_Adopt (N127): the notes of a former version have only names.
// What the copies on disk tell of the former names is certain; without it a
// person of a directory that may be the one of the note is taken for the
// owner by the same DN and login only.
func TestKeyOwner_Adopt(t *testing.T) {
	bob := dirstate.Account{DN: bobEntry, SAM: "bob.brown"}
	moved := dirstate.Account{DN: "uid=bob,dc=example,dc=net", SAM: "bob.brown"}
	login := dirstate.Account{DN: bobEntry, SAM: "robert"}
	note := func(up string, beside ...string) keyOwner {
		return keyOwner{Upstream: up, DN: dirstate.AccountKey("", bobEntry), Name: "bob.brown", Beside: beside}
	}
	shared := note("ad")
	shared.Shared = &keyShare{Upstreams: [2]string{"ad", "two"}}
	type conf = map[string]string
	two := conf{"ad": "s1", "two": "s2"}
	for _, c := range []struct {
		name  string
		o     keyOwner
		now   conf
		was   conf       // what the copies tell of the former names
		more  []keyOwner // other notes of the store
		known []string   // names the store has besides
		up    string
		owner []dirstate.Account // who is taken for the owner
		not   []dirstate.Account // who is not
	}{
		{name: "nothing changed", o: note("ad", "two"), now: two, up: "ad", owner: []dirstate.Account{bob, moved}},
		{name: "nothing changed, the copies tell it", o: note("ad"), now: two, was: conf{"ad": "ad"}, up: "ad", owner: []dirstate.Account{bob, moved}},
		{name: "nothing beside", o: note("ad"), now: two, up: "ad", owner: []dirstate.Account{bob}, not: []dirstate.Account{moved, login}},
		{name: "nothing changed, a directory of another note is gone long ago", o: note("ad", "two"), now: two,
			more: []keyOwner{note("old", "ad", "two")}, up: "ad", owner: []dirstate.Account{bob, moved}},
		{name: "one is gone", o: note("ad", "two"), now: conf{"ad": "s1"}, up: "ad", owner: []dirstate.Account{bob}, not: []dirstate.Account{moved, login}},
		{name: "one is gone, the copies tell the other", o: note("ad", "two"), now: conf{"ad": "s1"}, was: conf{"ad": "ad"}, up: "ad", owner: []dirstate.Account{bob, moved}},
		{name: "one that had the key is gone", o: shared, now: conf{"ad": "s1"}, up: "ad", owner: []dirstate.Account{bob}, not: []dirstate.Account{moved}},
		{name: "ad is gone", o: note("ad", "two"), now: conf{"two": "s2"}, up: "two", not: []dirstate.Account{bob, moved}},
		{name: "ad is gone, nothing beside, another note tells of two", o: note("ad"), now: conf{"two": "s2"}, more: []keyOwner{note("two")}, up: "two", not: []dirstate.Account{bob, moved}},
		{name: "its name is taken", o: note("ad", "two"), now: conf{"ad": "s2"}, was: conf{"two": "ad"}, up: "ad", not: []dirstate.Account{bob, moved}},
		{name: "its name is taken, no note names the other", o: note("ad"), now: conf{"ad": "s2"}, was: conf{"two": "ad"}, known: []string{"two"}, up: "ad", not: []dirstate.Account{bob, moved}},
		{name: "its name is taken, a third one has the name of the other", o: note("ad", "two"), now: conf{"ad": "s2", "two": "s3"}, was: conf{"two": "ad"}, up: "ad", not: []dirstate.Account{bob, moved}},
		{name: "the other one of that step", o: note("two", "ad"), now: conf{"ad": "s2", "two": "s3"}, was: conf{"two": "ad"}, up: "ad", owner: []dirstate.Account{bob, moved}},
		{name: "the third one of that step", o: note("ad", "two"), now: conf{"ad": "s2", "two": "s3"}, was: conf{"two": "ad"}, up: "two", not: []dirstate.Account{bob, moved}},
		{name: "renamed", o: note("ad", "two"), now: conf{"corp": "s1", "two": "s2"}, was: conf{"ad": "corp"}, up: "corp", owner: []dirstate.Account{bob, moved}, not: []dirstate.Account{{DN: moved.DN, SAM: "petro"}}},
		{name: "renamed, the person of two", o: note("ad", "two"), now: conf{"corp": "s1", "two": "s2"}, was: conf{"ad": "corp"}, up: "two", not: []dirstate.Account{bob}},
		{name: "the other one was renamed", o: note("two", "ad"), now: conf{"corp": "s1", "two": "s2"}, was: conf{"ad": "corp"}, up: "two", owner: []dirstate.Account{bob, moved}},
		{name: "perhaps renamed", o: note("ad", "two"), now: conf{"corp": "s1", "two": "s2"}, up: "corp", owner: []dirstate.Account{bob}, not: []dirstate.Account{moved, login}},
		{name: "perhaps renamed, the person of two", o: note("ad", "two"), now: conf{"corp": "s1", "two": "s2"}, up: "two", not: []dirstate.Account{bob}},
		{name: "perhaps renamed, but the other one was", o: note("ad", "two"), now: conf{"corp": "s2"}, was: conf{"two": "corp"}, up: "corp", not: []dirstate.Account{bob, moved}},
		{name: "perhaps renamed, its name is taken", o: note("ad", "two"), now: conf{"ad": "s2", "corp": "s1"}, was: conf{"two": "ad"}, up: "corp", owner: []dirstate.Account{bob}, not: []dirstate.Account{moved}},
		{name: "the same, the one that has the name", o: note("ad", "two"), now: conf{"ad": "s2", "corp": "s1"}, was: conf{"two": "ad"}, up: "ad", not: []dirstate.Account{bob}},
		{name: "the names changed places, no note names the other", o: note("ad"), now: conf{"ad": "s2", "two": "s1"}, was: conf{"two": "ad"}, up: "ad", not: []dirstate.Account{bob}},
		{name: "two people of one that is gone", o: note("ad", "two"), now: conf{"two": "s2"}, more: []keyOwner{note("ad", "two"), note("ad", "two")}, up: "two", not: []dirstate.Account{bob}},
		{name: "one directory perhaps renamed", o: note("ad"), now: conf{"corp": "s1"}, up: "corp", owner: []dirstate.Account{bob}, not: []dirstate.Account{moved}},
	} {
		st := stateOf(nil, c.now)
		owners := map[string]keyOwner{"k": c.o}
		for i, o := range c.more {
			owners[fmt.Sprint(i)] = o
		}
		owners = st.adopt(nil, owners, c.known, func(names map[string]bool) map[string]string {
			out := maps.Clone(c.was)
			maps.DeleteFunc(out, func(name, _ string) bool { return !names[name] })
			return out
		})
		got := owners["k"]
		if got.Dir == 0 || got.Beside != nil {
			t.Errorf("%s: the note %+v", c.name, got)
		}
		for i := range c.owner {
			if st.strangerTo(&got, c.up, &c.owner[i]) {
				t.Errorf("%s: %+v is taken for somebody else", c.name, c.owner[i])
			}
		}
		for i := range c.not {
			if !st.strangerTo(&got, c.up, &c.not[i]) {
				t.Errorf("%s: %+v is taken for the owner", c.name, c.not[i])
			}
		}
		left := map[string]int{}
		for i := range st.dirs {
			if left[st.dirs[i].Name]++; st.dirs[i].Gone && left[st.dirs[i].Name] > 1 && st.dirID(st.dirs[i].Name) == 0 {
				t.Errorf("%s: one directory is in the list twice: %+v", c.name, st.dirs)
			}
		}
		if again := st.adopt(nil, owners, nil, func(map[string]bool) map[string]string { return nil })["k"]; again.Dir != got.Dir {
			t.Errorf("%s: a second look gives another directory: %+v", c.name, again)
		}
	}
	nobodys := stateOf(nil, conf{"ad": "s1"}).adopt(nil, map[string]keyOwner{"k": {}}, nil, func(map[string]bool) map[string]string { return nil })["k"]
	if nobodys.Dir != 0 {
		t.Errorf("records of nobody got a directory: %+v", nobodys)
	}
}

// TestKeyOwner_AdoptAgain (N127): a former version ran after this one and
// left the list. A name counts only for the directory the list has under it.
func TestKeyOwner_AdoptAgain(t *testing.T) {
	// Another directory of the name ad was there before.
	was := listOf(listOf(listOf(nil, map[string]string{"ad": "s9"}), map[string]string{"two": "s2"}), map[string]string{"ad": "s1", "two": "s2"})
	bob := dirstate.Account{DN: bobEntry, SAM: "bob.brown"}
	for _, c := range []struct {
		name string
		now  map[string]string
		up   string
		want bool
	}{
		{"nothing changed", map[string]string{"ad": "s1", "two": "s2"}, "ad", false},
		{"another directory of the name", map[string]string{"ad": "s3", "two": "s2"}, "ad", true},
		{"the other directory of the name", map[string]string{"ad": "s2"}, "ad", true},
		{"gone", map[string]string{"two": "s2"}, "two", true},
	} {
		st := &sharedState{places: dirPlacesOf(c.now), generic: map[string]bool{}, same: map[[2]string]bool{}}
		for up := range c.now {
			st.generic[up] = true
		}
		st.dirs = followDirs(was, st.places, false)
		o := st.adopt(was, map[string]keyOwner{"k": {Upstream: "ad", DN: dirstate.AccountKey("", bobEntry), Name: "bob.brown", Beside: []string{"two"}}},
			nil, func(map[string]bool) map[string]string { return nil })["k"]
		if got := st.strangerTo(&o, c.up, &bob); got != c.want {
			t.Errorf("%s: a stranger: %v, want %v (%+v, %+v)", c.name, got, c.want, o, st.dirs)
		}
	}
}

// TestFormerly: the copies on disk tell the former names of the directories.
func TestFormerly(t *testing.T) {
	section := func(server string) *config.Upstream {
		return &config.Upstream{Kind: "generic", Servers: []string{server}, BaseDN: "dc=example,dc=net"}
	}
	app := func(up string) *config.Profile { return &config.Profile{Mode: "proxy", Upstream: up, Auth: "local"} }
	first, second := section("ldap://dc1.example.org"), section("ldap://dc2.example.org")
	copies := map[string]string{"app": cacheFingerprint(app("ad"), first), "plain": cacheFingerprint(app("two"), second), "empty": "", "damaged": "-"}
	names := map[string]bool{"ad": true, "two": true, "corp": true}
	for _, c := range []struct {
		name string
		ups  map[string]*config.Upstream
		apps map[string]string // the directory of each application now
		want map[string]string
	}{
		{"nothing changed", map[string]*config.Upstream{"ad": first, "two": second}, map[string]string{"app": "ad", "plain": "two"}, map[string]string{"ad": "ad", "two": "two"}},
		{"renamed", map[string]*config.Upstream{"corp": first, "two": second}, map[string]string{"app": "corp", "plain": "two"}, map[string]string{"ad": "corp", "two": "two"}},
		{"the names changed places", map[string]*config.Upstream{"ad": second, "two": first}, map[string]string{"app": "two", "plain": "ad"}, map[string]string{"ad": "two", "two": "ad"}},
		{"the application changes too", map[string]*config.Upstream{"corp": first, "two": second}, map[string]string{"app": "two"}, map[string]string{"ad": "corp"}},
		{"a new server", map[string]*config.Upstream{"ad": section("ldap://dc3.example.org")}, map[string]string{"app": "ad"}, map[string]string{}},
		{"two names of one server", map[string]*config.Upstream{"ad": first, "corp": first}, map[string]string{"app": "corp"}, map[string]string{"ad": "ad"}},
		{"no copy, one without a text and a damaged one", map[string]*config.Upstream{"ad": first}, map[string]string{"new": "ad", "empty": "ad", "damaged": "ad"}, map[string]string{}},
	} {
		st := &sharedState{upstreams: c.ups}
		for _, name := range sortedKeys(c.apps) {
			st.sections = append(st.sections, copySection{name: name, p: app(c.apps[name])})
		}
		if got := st.formerly(copiesOf(copies), names); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// copiesOf are the copies on disk by application: the text each was made
// for, "-" for a damaged one.
type copiesOf map[string]string

func (copiesOf) Locked() bool { return false }

func (copiesOf) Put(string, string, []byte) error { return errors.New("not written here") }

func (c copiesOf) Get(_, key string) ([]byte, error) {
	fp, ok := c[key]
	switch {
	case !ok:
		return nil, store.ErrNotFound
	case fp == "-":
		return nil, store.ErrCorrupted
	}
	var out []byte
	err := dirstate.SaveReplica(putInto{&out}, key, dirstate.ReplicaRecord{Fingerprint: fp})
	return out, err
}

type putInto struct{ to *[]byte }

func (putInto) Locked() bool { return false }

func (putInto) Get(string, string) ([]byte, error) { return nil, store.ErrNotFound }

func (p putInto) Put(_, _ string, value []byte) error { *p.to = value; return nil }

// TestKeyOwner_Label: two directories of one name are told by the server.
func TestKeyOwner_Label(t *testing.T) {
	was := listOf(nil, map[string]string{"ad": "s1", "two": "s2"})
	o := keyOwner{Upstream: "ad", Dir: 1, Name: "bob.brown"}
	for _, c := range []struct {
		now      map[string]string
		up, want string
	}{
		{map[string]string{"ad": "s2"}, "ad", "ad, s1"},
		{map[string]string{"two": "s2"}, "two", "ad"},
		{map[string]string{"ad": "s1", "two": "s2"}, "ad", "ad"},
	} {
		if got := stateOf(was, c.now).ownerLabel(&o, c.up); got != c.want {
			t.Errorf("%v: %q, want %q", c.now, got, c.want)
		}
	}
	// One of a former note, whose servers nobody knows.
	st := stateOf(nil, map[string]string{"ad": "s2"})
	st.dirs = append(st.dirs, keyDir{ID: 2, Name: "ad", Gone: true})
	if got := st.ownerLabel(&keyOwner{Upstream: "ad", Dir: 2}, "ad"); got != "ad" {
		t.Errorf("without servers: %q", got)
	}
	// The alerts name both: that of a key in common, that of a move that
	// leaves the records, and that of records that left their key.
	w := &keyView{st: stateOf(was, map[string]string{"ad": "s2"}), complete: true, owners: map[string]keyOwner{"k": o}}
	hers := dirstate.Account{DN: "uid=bob,dc=example,dc=net", SAM: "bob.brown"}
	if other, ok := w.other("ad", "k", &hers); !ok || other != "ad, s1" {
		t.Errorf("the other directory: %q, %v", other, ok)
	}
	sh := &sharedKeys{}
	sh.view.Store(w)
	pairs, common := map[string]string{"k": "new"}, map[string][]string{}
	sh.notTheirs("ad", []dirstate.Account{hers}, func(*dirstate.Account) string { return "k" }, pairs, common)
	if want := []string{"bob.brown (ad)", "bob.brown (ad, s1)"}; len(pairs) != 0 || !slices.Equal(common["k"], want) {
		t.Errorf("a move takes the records along: %v, %v", pairs, common)
	}
	o.Upstream = "ad, s1"
	if got := o.people("ad", "bob.brown"); !slices.Equal(got, []string{"bob.brown (ad)", "bob.brown (ad, s1)"}) {
		t.Errorf("the people: %v", got)
	}
}

// TestAwayCase_Tells (N127): when the owner is only taken for somebody else,
// a block under the key goes on holding.
func TestAwayCase_Tells(t *testing.T) {
	const other = "uid=bob,dc=example,dc=net"
	for _, c := range []struct {
		name        string
		up          string
		unsure      bool
		entry, hers string
		dn          string
		want        bool
	}{
		{name: "another directory", up: "two", dn: other, want: true},
		{name: "another directory, the same DN", up: "two", dn: bobEntry},
		{name: "another directory of the name", up: "ad", dn: other, want: true},
		{name: "perhaps the same directory", up: "ad", unsure: true, dn: other},
		{name: "perhaps the same directory, one entry has no name", up: "ad", unsure: true, entry: "e1", dn: other},
		{name: "perhaps the same directory, another entry", up: "ad", unsure: true, entry: "e1", hers: "e2", dn: other, want: true},
		{name: "nobody knows whose", dn: other},
	} {
		a := awayCase{unsure: c.unsure, owner: keyOwner{Upstream: c.up, Entry: c.entry, DN: dirstate.AccountKey("", bobEntry)},
			keeper: ownedKey{upstream: "ad", acct: dirstate.Account{DN: c.dn, Entry: c.hers}}}
		if got := a.tells(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestInUse: a directory that left the configuration stays in the list
// while a note names it, and the list is read back as it was written.
func TestInUse(t *testing.T) {
	list := listOf(listOf(nil, map[string]string{"ad": "s1", "old": "s3", "two": "s2"}), map[string]string{"two": "s2"})
	kept := inUse(list, map[string]keyOwner{"k": {Upstream: "ad", Dir: 1}})
	raw, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"id":1,"name":"ad","servers":["s1"],"base":"dc=example,dc=net","gone":true},{"id":3,"name":"two","servers":["s2"],"base":"dc=example,dc=net"}]`; string(raw) != want {
		t.Errorf("the list: %s, want %s", raw, want)
	}
	perhaps := kept[0]
	if perhaps.Maybe = []int{2}; perhaps.equal(&kept[0]) {
		t.Error("what a directory may be is not written")
	}
	if none := inUse(listOf(nil, nil), nil); none == nil {
		t.Error("a list without directories is taken for none")
	}
}
