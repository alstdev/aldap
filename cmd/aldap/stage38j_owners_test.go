package main

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// TestKeyOwner_DirectoryRemoved (N113): two people of the directories ad and
// two had one login and one DN; then the configuration changes. The records
// of the one of ad stay with that person when ad got another name, and are
// never those of the other one.
func TestKeyOwner_DirectoryRemoved(t *testing.T) {
	first := dirstate.Account{DN: bobEntry, SAM: "bob.brown"}
	entry := func(a dirstate.Account, id string) dirstate.Account { a.Entry = id; return a }
	moved := dirstate.Account{DN: "uid=bob,dc=example,dc=net", SAM: "Bob.Brown"}
	both := &keyShare{Upstreams: [2]string{"ad", "two"}, Names: []string{"bob.brown", "bob.brown"}}
	for _, c := range []struct {
		name   string
		entry  string
		shared *keyShare
		now    map[string]string // the server of each directory
		up     string
		a      dirstate.Account
		want   bool
	}{
		{name: "had the key together, ad removed", shared: both, now: map[string]string{"two": "s2"}, up: "two", a: first, want: true},
		{name: "never had the key together, ad removed", now: map[string]string{"two": "s2"}, up: "two", a: first, want: true},
		{name: "the same login only, ad removed", now: map[string]string{"two": "s2"}, up: "two", a: moved, want: true},
		{name: "another entry, ad removed", entry: "e1", now: map[string]string{"two": "s2"}, up: "two", a: entry(first, "e2"), want: true},
		{name: "another entry, both had the key, ad removed", entry: "e1", shared: both, now: map[string]string{"two": "s2"}, up: "two", a: entry(first, "e2"), want: true},
		{name: "ad removed, the other one got another name", now: map[string]string{"new": "s2"}, up: "new", a: first, want: true},
		{name: "ad removed, the other one got its name", entry: "e1", now: map[string]string{"ad": "s2"}, up: "ad", a: entry(first, "e2"), want: true},
		{name: "ad removed, somebody else there got its name", now: map[string]string{"ad": "s2"}, up: "ad", a: dirstate.Account{DN: "uid=petro,dc=example,dc=net", SAM: "petro.new"}, want: true},
		{name: "both removed, a third one", shared: both, now: map[string]string{"new": "s3"}, up: "new", a: first, want: true},
		{name: "ad removed, the other one got its name, one login", now: map[string]string{"ad": "s2"}, up: "ad", a: moved, want: true},
		{name: "ad removed, the other one got its name, one login and DN", now: map[string]string{"ad": "s2"}, up: "ad", a: first, want: true},
		{name: "both removed, a third one got its name", now: map[string]string{"ad": "s3"}, up: "ad", a: first, want: true},
		{name: "ad and two changed their names, the person of two", now: map[string]string{"ad": "s2", "two": "s1"}, up: "ad", a: first, want: true},
		{name: "ad removed, two got its name and a third one the name two", now: map[string]string{"ad": "s2", "two": "s3"}, up: "ad", a: first, want: true},
		{name: "the same, the third one", now: map[string]string{"ad": "s2", "two": "s3"}, up: "two", a: first, want: true},

		{name: "ad and two changed their names", now: map[string]string{"ad": "s2", "two": "s1"}, up: "two", a: first},
		{name: "ad renamed, two removed", now: map[string]string{"new": "s1"}, up: "new", a: moved},
		{name: "a new server of ad", now: map[string]string{"ad": "s3", "two": "s2"}, up: "ad", a: moved},
		{name: "new servers of both", now: map[string]string{"ad": "s3", "two": "s4"}, up: "ad", a: moved},
		{name: "ad renamed", now: map[string]string{"new": "s1", "two": "s2"}, up: "new", a: first},
		{name: "ad renamed, both had the key", shared: both, now: map[string]string{"new": "s1", "two": "s2"}, up: "new", a: first},
		{name: "ad renamed, the login is the same", now: map[string]string{"new": "s1", "two": "s2"}, up: "new", a: moved},
		{name: "ad renamed, the entry tells it", entry: "e1", shared: both, now: map[string]string{"new": "s1"}, up: "new", a: entry(moved, "e1")},
		{name: "ad renamed, the person of two", now: map[string]string{"new": "s1", "two": "s2"}, up: "two", a: first, want: true},
		{name: "ad alone renamed", now: map[string]string{"new": "s1"}, up: "new", a: first},
		{name: "ad is back", now: map[string]string{"ad": "s1", "two": "s2"}, up: "ad", a: first},
		{name: "two removed", entry: "e1", shared: both, now: map[string]string{"ad": "s1"}, up: "ad", a: entry(first, "e1")},
		{name: "two removed, no entry names", now: map[string]string{"ad": "s1"}, up: "ad", a: first},
		{name: "the entry is made anew", entry: "e1", now: map[string]string{"ad": "s1", "two": "s2"}, up: "ad", a: entry(first, "e3")},
	} {
		was := listOf(nil, map[string]string{"ad": "s1", "two": "s2"})
		o := keyOwner{Upstream: "ad", Dir: was[0].ID, Entry: c.entry, DN: dirstate.AccountKey("", bobEntry), Name: "bob.brown", Shared: c.shared}
		st := stateOf(was, c.now)
		if got := st.strangerTo(&o, c.up, &c.a); got != c.want {
			t.Errorf("%s: a stranger: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestKeyOwner_RenamedWhileShared (N113): ad gets another name while a person
// of two has the key too. The records are still those of the person of ad
// when the keys differ again.
func TestKeyOwner_RenamedWhileShared(t *testing.T) {
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	since := now.Add(-time.Hour)
	bob := ownedKey{upstream: "new", acct: dirstate.Account{DN: bobEntry, SAM: "bob.brown"}}
	other := ownedKey{upstream: "two", acct: dirstate.Account{DN: bobEntry, SAM: "bob.brown"}}
	dirs := listOf(nil, map[string]string{"ad": "s1", "two": "s2"})
	note := ownerOf(&bob)
	note.Dir = dirs[0].ID
	note.Upstream, note.Shared = "ad", &keyShare{Upstreams: [2]string{"ad", "two"}, Names: []string{"bob.brown", "bob.brown"}, Since: since}
	none := func(string) (keyOwner, bool) { return keyOwner{}, false }
	stays := func(string, time.Time) bool { return true }
	look := func(people ...ownedKey) (*keyOwner, *ownedKey) {
		w := ownerView(true, true, map[string]keyOwner{"k": note}, people...)
		w.st = stateOf(dirs, map[string]string{"new": "s1", "two": "s2"})
		got, keeper := w.judge("k", nil, none, stays, now)
		if got == nil {
			t.Fatal("no note")
		}
		note = *got
		return got, keeper
	}
	if got, keeper := look(other, bob); keeper != nil || got.Upstream != "new" || got.Shared == nil || got.Shared.Upstreams != [2]string{"new", "two"} || !got.Shared.Since.Equal(since) {
		t.Fatalf("both have the key: %+v, %+v", got, keeper)
	}
	was := note
	if got, keeper := look(bob); keeper != nil || got.Upstream != "new" || got.Shared != nil {
		t.Errorf("the owner alone: %+v, %+v", got, keeper)
	}
	note = was
	if got, keeper := look(other); keeper == nil || got.Shared == nil {
		t.Errorf("the other one alone: %+v, %+v", got, keeper)
	}
}

// TestKeyOwner_PeopleOfOneLogin: with one login the alert names the
// directories of both people.
func TestKeyOwner_PeopleOfOneLogin(t *testing.T) {
	for _, c := range []struct {
		o    keyOwner
		want []string
	}{
		{keyOwner{Upstream: "ad", Name: "bob.brown"}, []string{"bob.brown (ad)", "bob.brown (two)"}},
		{keyOwner{Shared: &keyShare{Upstreams: [2]string{"ad", "two"}, Names: []string{"bob.brown", "bob.brown"}}}, []string{"bob.brown (ad)", "bob.brown (two)"}},
		{keyOwner{Upstream: "ad", Name: "alice.adams"}, []string{"alice.adams", "bob.brown"}},
		{keyOwner{}, []string{"bob.brown"}},
	} {
		if got := c.o.people("two", "bob.brown"); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.o, got, c.want)
		}
	}
}

// TestSharedKeys_NeitherHasACopy (N115): applications of two directories,
// none with a copy, ask about people with one key. The second one is refused
// at once, the first one from the next request on, and the alert is there;
// once the key is of one person again, the look that comes tells it.
func TestSharedKeys_NeitherHasACopy(t *testing.T) {
	clk := &webClock{t: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)}
	v := &vaultState{now: clk.now, log: slog.New(slog.DiscardHandler), ctx: t.Context()}
	s := &sharedKeys{v: v}
	v.shared = s
	s.waiting.Store(true) // the look comes in this test, not from a timer
	st := &sharedState{several: true, generic: map[string]bool{"ad": true, "two": true}, same: map[[2]string]bool{}}
	s.state.Store(st)
	s.view.Store(&keyView{st: st})
	ask := func(up, name, id string) dirstate.Account {
		a := dirstate.Account{DN: "uid=" + name + ",dc=example,dc=net", SAM: name, ID: id}
		s.mark(up, &a)
		return a
	}
	if a := ask("ad", "bob.brown", "7"); a.Shared {
		t.Error("the first person, alone")
	}
	if a := ask("ad", "bob.brown", "7"); a.Shared {
		t.Error("the first person, again")
	}
	if a := ask("two", "vera.hill", "8"); a.Shared {
		t.Error("a person with another key")
	}
	if a := ask("two", "petro.new", "7"); !a.Shared || a.Key() != "" {
		t.Errorf("the second person is not refused: %+v", a)
	}
	if a := ask("ad", "bob.brown", "7"); !a.Shared {
		t.Errorf("the first person is not refused: %+v", a)
	}
	if told := s.alerts(); len(told) != 1 || told[0].Object != "ad, two" {
		t.Errorf("alerts: %+v", told)
	}
	if a := ask("two", "petro.new", "9"); a.Shared {
		t.Errorf("with a key of the own: %+v", a)
	}
	if a := ask("ad", "bob.brown", "7"); a.Shared {
		t.Errorf("the first person, alone again: %+v", a)
	}
}

// TestKeyNote_StaysWithRecords (N114): the note of a person who left stays,
// after the term of the sign-in history too, while a record of any kind is
// under the key. TestAccountBuckets_Complete keeps the list of the kinds whole.
func TestKeyNote_StaysWithRecords(t *testing.T) {
	k := newStoreKeys(t)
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
	clk := &webClock{t: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)}
	v := &vaultState{st: st, now: clk.now, log: slog.New(slog.DiscardHandler)}
	v.history = &signinState{h: signin.New(st, signin.Options{Now: clk.now, Days: func() int { return 90 }, Logger: v.log})}
	v.history.days.Store(90)
	key, other := dirstate.IDKey("E-bob.brown"), dirstate.IDKey("E-alice.adams")
	left := clk.now()
	stays := func() bool { return (&sharedKeys{v: v}).staysNoted(clk.now())(key, left) }
	if !stays() {
		t.Error("within the term of the history")
	}
	clk.add(91 * 24 * time.Hour)
	for i := range accountBuckets {
		b := &accountBuckets[i]
		name, value := key, `{}`
		foreign := other
		switch b.name {
		case store.BucketInactivity:
			name, foreign = "la/"+key, "la/"+other
		case store.BucketPrivacyLog:
			name, foreign = key+"\x002026-01-01", other+"\x002026-01-01"
		case store.BucketConsoleConfig:
			name, foreign = "seen/"+key, "seen/"+other
		}
		values := [2]string{value, value}
		if b.owner != nil {
			name, foreign = "r1", "r2"
			values = [2]string{`{"key":"` + key + `"}`, `{"key":"` + other + `"}`}
			if b.name == store.BucketSigninHistory {
				values = [2]string{signinRecord(key), signinRecord(other)}
			}
		}
		if err := st.Put(b.name, foreign, []byte(values[1])); err != nil {
			t.Fatal(err)
		}
		if stays() {
			t.Fatalf("%s: a record of somebody else holds the note", b.name)
		}
		if err := st.Put(b.name, name, []byte(values[0])); err != nil {
			t.Fatal(err)
		}
		if !stays() {
			t.Errorf("%s: the note goes while a record is under the key", b.name)
		}
		if err := st.Delete(b.name, name); err != nil {
			t.Fatal(err)
		}
	}
}
