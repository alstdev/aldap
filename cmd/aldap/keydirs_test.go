package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"aldap/internal/dirstate"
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

func listOf(was []keyDir, now map[string]string) []keyDir { return followDirs(was, dirPlacesOf(now)) }

// stateOf is the state of a configuration that comes after the list was.
func stateOf(was []keyDir, now map[string]string) *sharedState {
	st := &sharedState{several: len(now) > 1, places: dirPlacesOf(now), generic: map[string]bool{}, same: map[[2]string]bool{}}
	for a, p := range st.places {
		st.generic[a] = true
		for b, o := range st.places {
			st.same[[2]string{a, b}] = p.near(&o)
		}
	}
	st.dirs = followDirs(was, st.places)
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
	if list := followDirs(nil, nil); list == nil {
		t.Error("a list without directories is taken for none")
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
func TestKeyOwner_Adopt(t *testing.T) {
	bob := dirstate.Account{DN: bobEntry, SAM: "bob.brown"}
	moved := dirstate.Account{DN: "uid=bob,dc=example,dc=net", SAM: "bob.brown"}
	note := func(up string, beside ...string) keyOwner {
		return keyOwner{Upstream: up, DN: dirstate.AccountKey("", bobEntry), Name: "bob.brown", Beside: beside}
	}
	shared := note("ad")
	shared.Shared = &keyShare{Upstreams: [2]string{"ad", "two"}}
	for _, c := range []struct {
		name string
		o    keyOwner
		now  map[string]string
		more []keyOwner // other notes of the store
		up   string
		a    dirstate.Account
		dir  int
		want bool
	}{
		{name: "nothing changed", o: note("ad", "two"), now: map[string]string{"ad": "s1", "two": "s2"}, up: "ad", a: moved, dir: 1},
		{name: "nothing changed, nothing beside", o: note("ad"), now: map[string]string{"ad": "s1", "two": "s2"}, up: "ad", a: moved, dir: 1},
		{name: "nothing changed, a directory of another note is gone long ago", o: note("ad", "two"), now: map[string]string{"ad": "s1", "two": "s2"},
			more: []keyOwner{note("old", "ad", "two")}, up: "ad", a: moved, dir: 1},
		{name: "one is gone, the same DN", o: note("ad", "two"), now: map[string]string{"ad": "s1"}, up: "ad", a: bob},
		{name: "one is gone, the login only", o: note("ad", "two"), now: map[string]string{"ad": "s1"}, up: "ad", a: moved, want: true},
		{name: "one that had the key is gone, the login only", o: shared, now: map[string]string{"ad": "s1"}, up: "ad", a: moved, want: true},
		{name: "nothing beside, another note tells of one that is gone", o: note("ad"), now: map[string]string{"ad": "s1"}, more: []keyOwner{note("two")}, up: "ad", a: moved, want: true},
		{name: "ad is gone, nothing beside", o: note("ad"), now: map[string]string{"two": "s2"}, up: "two", a: bob, want: true},
		{name: "ad is gone", o: note("ad", "two"), now: map[string]string{"two": "s2"}, up: "two", a: bob, want: true},
	} {
		st := stateOf(nil, c.now)
		owners := map[string]keyOwner{"k": c.o}
		for i, o := range c.more {
			owners[fmt.Sprint(i)] = o
		}
		got := st.adopt(owners)["k"]
		if got.Dir != c.dir || got.Beside != nil {
			t.Errorf("%s: the note %+v, want the directory %d", c.name, got, c.dir)
		}
		if stranger := st.strangerTo(&got, c.up, &c.a); stranger != c.want {
			t.Errorf("%s: a stranger: %v, want %v", c.name, stranger, c.want)
		}
	}
	nobodys := stateOf(nil, map[string]string{"ad": "s1"}).adopt(map[string]keyOwner{"k": {}})["k"]
	if nobodys.Dir != 0 {
		t.Errorf("records of nobody got a directory: %+v", nobodys)
	}
}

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
	o.Upstream = "ad, s1"
	if got := o.people("ad", "bob.brown"); !slices.Equal(got, []string{"bob.brown (ad)", "bob.brown (ad, s1)"}) {
		t.Errorf("the people: %v", got)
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
	if none := inUse(listOf(nil, nil), nil); none == nil {
		t.Error("a list without directories is taken for none")
	}
}
