package main

import (
	"slices"
	"testing"
	"time"

	"aldap/internal/dirstate"
)

func ownerView(complete bool, recorded bool, owners map[string]keyOwner, people ...ownedKey) *keyView {
	w := &keyView{complete: complete, owners: owners, recorded: map[string]bool{"k": recorded},
		st: stateOf(nil, map[string]string{"ad": "s1", "two": "s2"})}
	for _, p := range people {
		w.hs = append(w.hs, keyHolder{upstream: p.upstream, get: func(key string) (dirstate.Account, bool) { return p.acct, key == "k" }})
	}
	return w
}

// TestKeyOwner_Judge: whose the records under a key are, by what the copies,
// the notes and the store say.
func TestKeyOwner_Judge(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	const keep = 90 * 24 * time.Hour
	bob := ownedKey{upstream: "ad", acct: dirstate.Account{DN: bobEntry, SAM: "bob.brown"}}
	petro := ownedKey{upstream: "two", acct: dirstate.Account{DN: "uid=petro,dc=example,dc=net", SAM: "petro.new"}}
	bobs, petros := ownerOf(&bob), ownerOf(&petro)
	bobs.Dir, petros.Dir = 1, 2
	both := &keyShare{Upstreams: [2]string{"ad", "two"}, Names: []string{"bob.brown", "petro.new"}, Since: now.Add(-time.Hour)}
	with := func(o keyOwner, change func(o *keyOwner)) keyOwner { change(&o); return o }
	shared := with(bobs, func(o *keyOwner) { o.Shared = both })
	nobodys := keyOwner{Shared: both}
	gone := with(bobs, func(o *keyOwner) { o.Gone = now.Add(-time.Hour) })
	for _, c := range []struct {
		name     string
		complete bool
		recorded bool
		note     *keyOwner
		left     *keyOwner
		people   []ownedKey
		want     *keyOwner
		away     string // who has the key when its records leave
	}{
		{name: "one person", complete: true, recorded: true, people: []ownedKey{bob}, want: &bobs},
		{name: "without records yet", complete: true, people: []ownedKey{bob}, want: &bobs},
		{name: "two people, the records were of one", complete: true, recorded: true, note: &bobs, people: []ownedKey{bob, petro},
			want: new(with(bobs, func(o *keyOwner) { o.Shared = &keyShare{Upstreams: both.Upstreams, Names: both.Names, Since: now} }))},
		{name: "two people, nobody knows whose", complete: true, recorded: true, people: []ownedKey{petro, bob},
			want: &keyOwner{Shared: &keyShare{Upstreams: both.Upstreams, Names: both.Names, Since: now}}},
		{name: "found again", complete: true, recorded: true, note: &shared, people: []ownedKey{petro, bob}, want: &shared},
		{name: "a copy is not read: the note holds", recorded: true, note: &shared, people: []ownedKey{petro}, want: &shared},
		{name: "a copy is not read: the records may be of another", recorded: true, people: []ownedKey{petro}},
		{name: "a copy is not read: no records yet", people: []ownedKey{petro}, want: &petros},
		{name: "the owner stays", complete: true, recorded: true, note: &shared, people: []ownedKey{bob}, want: &bobs},
		{name: "the other stays", complete: true, recorded: true, note: &shared, people: []ownedKey{petro}, want: &shared, away: "petro.new"},
		{name: "one stays, nobody knows whose", complete: true, recorded: true, note: &nobodys, people: []ownedKey{bob}, want: &nobodys, away: "bob.brown"},
		{name: "the owner left", complete: true, recorded: true, note: &bobs, want: new(with(bobs, func(o *keyOwner) { o.Gone = now }))},
		{name: "the owner left before the notes", complete: true, recorded: true, left: &bobs, want: new(with(bobs, func(o *keyOwner) { o.Gone = now }))},
		{name: "the owner left without records", complete: true, note: &gone, want: new(with(gone, func(o *keyOwner) { o.Name = "" }))},
		{name: "and long ago", complete: true, note: new(with(bobs, func(o *keyOwner) { o.Gone = now.Add(-keep) }))},
		{name: "nobody, nothing noted", complete: true, recorded: true},
		{name: "another after the owner left", complete: true, recorded: true, note: &gone, people: []ownedKey{petro}, want: &gone, away: "petro.new"},
		{name: "another, the owner left before the notes", complete: true, recorded: true, left: &bobs, people: []ownedKey{petro}, want: &bobs, away: "petro.new"},
		{name: "the owner is back", complete: true, recorded: true, note: &gone, people: []ownedKey{bob}, want: &bobs},
		{name: "both are gone", complete: true, recorded: true, note: &shared, want: new(with(bobs, func(o *keyOwner) { o.Gone = now }))},
	} {
		t.Run(c.name, func(t *testing.T) {
			owners := map[string]keyOwner{}
			if c.note != nil {
				owners["k"] = *c.note
			}
			left := func(string) (keyOwner, bool) {
				if c.left == nil {
					return keyOwner{}, false
				}
				return *c.left, true
			}
			w := ownerView(c.complete, c.recorded, owners, c.people...)
			stays := func(_ string, at time.Time) bool { return now.Before(at.Add(keep)) }
			note, keeper := w.judge("k", nil, left, stays, now)
			if (note == nil) != (c.want == nil) || note != nil && !note.equal(c.want) {
				t.Errorf("the note: %+v, want %+v", note, c.want)
			}
			if (keeper == nil) != (c.away == "") || keeper != nil && keeper.acct.Name() != c.away {
				t.Errorf("who has the key now: %+v, want %q", keeper, c.away)
			}
		})
	}
}

// TestKeyOwner_Marks: who is refused the records under a key.
func TestKeyOwner_Marks(t *testing.T) {
	bob := ownedKey{upstream: "ad", acct: dirstate.Account{DN: bobEntry, SAM: "bob.brown", Entry: "e1"}}
	petro := ownedKey{upstream: "two", acct: dirstate.Account{DN: "uid=petro,dc=example,dc=net", SAM: "petro.new", Entry: "e2"}}
	note := ownerOf(&bob)
	note.Dir = 1
	bobs := map[string]keyOwner{"k": note}
	shared := map[string]keyOwner{"k": {Shared: &keyShare{Upstreams: [2]string{"ad", "two"}}}}
	for _, c := range []struct {
		name       string
		w          *keyView
		bob, petro bool
	}{
		{"the records of bob.brown", ownerView(true, true, bobs), false, true},
		{"while a copy is not read", ownerView(false, true, bobs), false, true},
		{"found in common", ownerView(false, true, shared), true, true},
		{"nothing noted, a copy not read", ownerView(false, true, nil), true, true},
		{"nothing noted, no records", ownerView(false, false, nil), false, false},
		{"nothing noted, everything read", ownerView(true, true, nil), false, false},
		{"both have the key", ownerView(true, true, nil, bob, petro), true, true},
	} {
		if got := c.w.marks("ad")("k", &bob.acct); got != c.bob {
			t.Errorf("%s: bob.brown refused: %v", c.name, got)
		}
		if got := c.w.marks("two")("k", &petro.acct); got != c.petro {
			t.Errorf("%s: petro.new refused: %v", c.name, got)
		}
	}
}

// TestKeyOwner_AnotherDirectory: a directory that is not in the
// configuration any more got another name: its people keep their records,
// somebody else does not get them, also with the same login or DN.
func TestKeyOwner_AnotherDirectory(t *testing.T) {
	st := stateOf(listOf(nil, map[string]string{"old": "s1"}), map[string]string{"new": "s1", "ad": "s2", "alias": "s2"})
	was := keyOwner{Upstream: "old", Dir: st.dirID("new"), DN: dirstate.AccountKey("", bobEntry), Entry: "e1", Name: "bob.brown"}
	in := func(up string) *keyOwner { o := was; o.Upstream, o.Dir = up, st.dirID(up); return &o }
	other := "uid=petro,dc=example,dc=net"
	for _, c := range []struct {
		name string
		o    *keyOwner
		up   string
		a    dirstate.Account
		want bool
	}{
		{"the same directory", in("new"), "new", dirstate.Account{DN: other, SAM: "petro.new", Entry: "e2"}, false},
		{"another directory", in("ad"), "new", dirstate.Account{DN: bobEntry, SAM: "bob.brown"}, true},
		{"a copy of the entry in another directory", in("ad"), "new", dirstate.Account{DN: other, Entry: "e1"}, false},
		{"another name of the same server", in("ad"), "alias", dirstate.Account{DN: bobEntry}, false},
		{"another entry there", in("ad"), "alias", dirstate.Account{DN: other}, true},
		{"the entry is made anew, seen under another name of the server", in("ad"), "alias", dirstate.Account{DN: bobEntry, Entry: "e2"}, false},
		{"renamed", &was, "new", dirstate.Account{DN: bobEntry, SAM: "bob.brown", Entry: "e1"}, false},
		{"another entry with the login", &was, "new", dirstate.Account{DN: other, SAM: "Bob.Brown", Entry: "e2"}, true},
		{"without entry names, the same login", &was, "new", dirstate.Account{DN: other, SAM: "Bob.Brown"}, false},
		{"another server without entry names, the same DN", &was, "new", dirstate.Account{DN: bobEntry, SAM: "bob"}, false},
		{"another server, another entry with the DN", &was, "new", dirstate.Account{DN: bobEntry, SAM: "bob", Entry: "e2"}, true},
		{"somebody else", &was, "new", dirstate.Account{DN: other, SAM: "petro.new"}, true},
	} {
		if got := st.strangerTo(c.o, c.up, &c.a); got != c.want {
			t.Errorf("%s: a stranger: %v, want %v", c.name, got, c.want)
		}
	}
	o := keyOwner{Name: "bob.brown", Shared: &keyShare{Names: []string{"bob.brown", "petro.new"}}}
	if got := o.people("two", "petro.new"); !slices.Equal(got, []string{"bob.brown", "petro.new"}) {
		t.Errorf("the people: %v", got)
	}
}
