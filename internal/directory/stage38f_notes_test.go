package directory

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// noteBehind writes a note into a chain behind the program.
func (f *fixture) noteBehind(t *testing.T, tx *store.DirTx, bucket, kind string, data any) {
	t.Helper()
	w, err := chain.Open(tx, bucket)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Note(f.now, kind, data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// erased returns the entryUUID of a user who was anonymised.
func (f *fixture) erasedUser(t *testing.T, uid, parent string) string {
	t.Helper()
	u := f.user(t, uid, parent)
	must[User](t)(f.d.UpdateUser(u.ID, UserInput{Disabled: bp(true)}, "admin"))
	if err := f.d.Anonymise(u.ID, f.now); err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// TestStage38f_NotedAuthors: a note gives a record of the history another
// author only when the program could have written it: the record knew no
// user as its author, and the entryUUID is of a user anonymised for good.
// The check counts such records.
func TestStage38f_NotedAuthors(t *testing.T) {
	t.Parallel()
	group := func(t *testing.T, f *fixture, _, _ string) string {
		t.Helper()
		g := must[Group](t)(f.d.CreateGroup(GroupInput{CN: sp("crew"), Parent: sp(f.ouID(t, "ou=groups,dc=example,dc=org"))}, "sync"))
		must[Group](t)(f.d.DeleteGroup(g.ID, nil, "sync"))
		if n, err := f.d.PurgeGroups(f.now.Add(time.Hour)); err != nil || n != 1 {
			t.Fatalf("%d groups, %v", n, err)
		}
		return g.ID
	}
	forged := func(t *testing.T, f *fixture, _, there string) string {
		t.Helper()
		if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
			return putJSON(tx, store.BucketDirMeta, metaTombstones, []Tombstone{{ID: there, Kind: KindUser, Year: f.now.Year()}})
		}); err != nil {
			t.Fatal(err)
		}
		return there
	}
	for _, tt := range []struct {
		name string
		by   string // the author of the record that is changed
		to   func(t *testing.T, f *fixture, erased, there string) string
		want string
	}{
		{"an author the directory knew", "alice", func(_ *testing.T, _ *fixture, erased, _ string) string { return erased }, chain.Changed},
		{"a user who is there", "sync", func(_ *testing.T, _ *fixture, _, there string) string { return there }, chain.Changed},
		{"an entry that never was", "sync", func(*testing.T, *fixture, string, string) string { return "3f0c6d53-5d3c-4d6b-9a57-3a3a3a3a3a3a" }, chain.Changed},
		{"a group that is gone", "sync", group, chain.Changed},
		{"a user who is there and has a tombstone", "sync", forged, chain.Changed},
		{"no author", "sync", func(*testing.T, *fixture, string, string) string { return "" }, chain.Changed},
		{"a user who is gone", "sync", func(_ *testing.T, _ *fixture, erased, _ string) string { return erased }, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			people := f.ouID(t, "ou=people,dc=example,dc=org")
			f.user(t, "alice", people)
			bob := f.user(t, "bob", people)
			gone := f.erasedUser(t, "carol", people)
			must[User](t)(f.d.UpdateUser(bob.ID, UserInput{Title: sp("Lead")}, tt.by))
			before := f.check(t)
			if before.Bad != nil || before.Noted.Records != 0 {
				t.Fatalf("untouched: %+v, %+v", before.Bad, before.Noted)
			}
			f.now = f.now.Add(time.Hour)
			id := tt.to(t, f, gone, bob.ID)
			var number uint64
			if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
				keys, err := tx.Keys(store.BucketDirHistory)
				if err != nil {
					return err
				}
				for _, k := range keys {
					if !strings.HasPrefix(k, bob.ID+"/") {
						continue // the fixture writes others as alice, before she is there too
					}
					raw, err := tx.Get(store.BucketDirHistory, k)
					if err != nil {
						return err
					}
					var r histRecord
					if err := json.Unmarshal(raw, &r); err != nil {
						return err
					}
					if r.By != tt.by {
						continue
					}
					number = r.N
					r.By, r.NameSalt = id, nil
					f.noteBehind(t, tx, store.BucketDirChain, noteAuthor, authorNote{ID: id, Numbers: []uint64{r.N}})
					return putJSON(tx, store.BucketDirHistory, k, r)
				}
				return nil
			}); err != nil || number == 0 {
				t.Fatalf("record %d, %v", number, err)
			}
			st := f.check(t)
			why := ""
			if st.Bad != nil {
				why = st.Bad.Reason
			}
			if why != tt.want || st.Bad != nil && st.Bad.Number != number {
				t.Errorf("%+v, want %q of %d", st.Bad, tt.want, number)
			}
			if tt.want == "" && (st.Noted.Records != 1 || !st.Noted.At.Equal(f.now)) {
				t.Errorf("noted %+v, want 1 at %s", st.Noted, f.now)
			}
		})
	}
}

// TestStage38f_AnonymisedAuthorIsCounted: a login that was the author
// before its user was there, anonymised by the program: the check holds and
// counts the record.
func TestStage38f_AnonymisedAuthorIsCounted(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	bob := f.user(t, "bob", people)
	must[User](t)(f.d.UpdateUser(bob.ID, UserInput{Title: sp("Lead")}, "carol"))
	f.now = f.now.Add(time.Hour)
	gone := f.erasedUser(t, "carol", people)
	st := f.check(t)
	if st.Bad != nil || st.Noted.Records != 1 || !st.Noted.At.Equal(f.now) {
		t.Errorf("history: %+v, noted %+v", st.Bad, st.Noted)
	}
	if why, st := f.checkValues(t, chain.CheckOptions{}); why != "" || st.Noted.Records != 2 || st.Removed != 1 || !st.Noted.At.Equal(f.now) {
		t.Errorf("values: %+v, noted %+v, removed %d", st.Bad, st.Noted, st.Removed)
	}
	hist, err := f.d.History(bob.ID)
	if err != nil || hist[0].By != gone {
		t.Errorf("%+v, %v", hist, err)
	}
}

// TestStage38f_NotedAuthorsOfValues is the same for the log of values: the
// place of the login takes nothing but the entryUUID of a user who is gone.
func TestStage38f_NotedAuthorsOfValues(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		set  func(erased, there string) (by, author, as string)
		want string
	}{
		{"a login", func(string, string) (string, string, string) { return "bob", "", "bob/" }, chain.Changed},
		{"a user who is there", func(_, there string) (string, string, string) { return there, there, there }, chain.Changed},
		{"a login with an entryUUID", func(erased, _ string) (string, string, string) { return "bob", erased, "bob/" + erased }, chain.Changed},
		{"nobody", func(string, string) (string, string, string) { return "", "", "" }, chain.Changed},
		{"a user who is gone", func(erased, _ string) (string, string, string) { return erased, erased, erased }, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newValuesFixture(t)
			people := f.ouID(t, "ou=people,dc=example,dc=org")
			bob := f.user(t, "bob", people)
			gone := f.erasedUser(t, "carol", people)
			must[User](t)(f.d.UpdateUser(bob.ID, UserInput{Title: sp("Lead")}, "sync"))
			_, before := f.checkValues(t, chain.CheckOptions{})
			f.now = f.now.Add(time.Hour)
			by, author, as := tt.set(gone, bob.ID)
			var number uint64
			if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
				keys, err := tx.Keys(store.BucketDirValues)
				if err != nil {
					return err
				}
				for _, k := range keys {
					raw, err := tx.Get(store.BucketDirValues, k)
					if err != nil {
						return err
					}
					var r valueRecord
					if err := json.Unmarshal(raw, &r); err != nil {
						return err
					}
					if r.By != "sync" {
						continue
					}
					number = r.N
					r.By, r.Author, r.NameSalt = by, author, nil
					f.noteBehind(t, tx, store.BucketDirValuesChain, "forgotten", map[string]any{"numbers": []uint64{r.N}, "as": as})
					return putJSON(tx, store.BucketDirValues, k, r)
				}
				return nil
			}); err != nil || number == 0 {
				t.Fatalf("record %d, %v", number, err)
			}
			why, st := f.checkValues(t, chain.CheckOptions{})
			if why != tt.want || st.Bad != nil && st.Bad.Number != number {
				t.Errorf("%+v, want %q of %d", st.Bad, tt.want, number)
			}
			if tt.want == "" && (st.Noted.Records != before.Noted.Records+1 || !st.Noted.At.Equal(f.now)) {
				t.Errorf("noted %+v after %+v", st.Noted, before.Noted)
			}
		})
	}
}
