package directory

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// historyOf finds the record of the history with the number n.
func historyOf(t *testing.T, tx *store.DirTx, n uint64) (string, histRecord) {
	t.Helper()
	var key string
	var out histRecord
	if err := tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
		var r histRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return err
		}
		if r.N == n {
			key, out = k, r
		}
		return nil
	}); err != nil || key == "" {
		t.Fatalf("record %d not found, %v", n, err)
	}
	return key, out
}

// check checks the history; records of the day before may be deleted.
func (f *fixture) check(t *testing.T, ends ...chain.Point) HistoryState {
	t.Helper()
	st, err := f.d.CheckHistory(ends, f.now.AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// TestHistoryChain_Tampering: the check names the first record of the
// history that was changed or taken out, the name of its author included.
func TestHistoryChain_Tampering(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		edit   func(t *testing.T, tx *store.DirTx, n uint64)
		reason string
	}{
		{"untouched", func(*testing.T, *store.DirTx, uint64) {}, ""},
		{"fields", func(t *testing.T, tx *store.DirTx, n uint64) {
			t.Helper()
			k, r := historyOf(t, tx, n)
			r.Fields = []string{"mail"}
			if err := putJSON(tx, store.BucketDirHistory, k, r); err != nil {
				t.Fatal(err)
			}
		}, chain.Changed},
		{"name_of_author", func(t *testing.T, tx *store.DirTx, n uint64) {
			t.Helper()
			k, r := historyOf(t, tx, n)
			r.By = "someone"
			if err := putJSON(tx, store.BucketDirHistory, k, r); err != nil {
				t.Fatal(err)
			}
		}, chain.Changed},
		{"name_and_salt_of_author", func(t *testing.T, tx *store.DirTx, n uint64) {
			t.Helper()
			k, r := historyOf(t, tx, n)
			r.By, r.NameSalt = "someone", nil
			if err := putJSON(tx, store.BucketDirHistory, k, r); err != nil {
				t.Fatal(err)
			}
		}, chain.Changed},
		{"taken_out", func(t *testing.T, tx *store.DirTx, n uint64) {
			t.Helper()
			k, _ := historyOf(t, tx, n)
			if err := tx.Delete(store.BucketDirHistory, k); err != nil {
				t.Fatal(err)
			}
		}, chain.Missing},
		{"another_entry", func(t *testing.T, tx *store.DirTx, n uint64) {
			t.Helper()
			k, r := historyOf(t, tx, n)
			if err := tx.Delete(store.BucketDirHistory, k); err != nil {
				t.Fatal(err)
			}
			_, seq, _ := strings.Cut(k, "/")
			if err := putJSON(tx, store.BucketDirHistory, "0b0b0b0b-0000-4000-8000-000000000001/"+seq, r); err != nil {
				t.Fatal(err)
			}
		}, chain.Changed},
		{"added", func(t *testing.T, tx *store.DirTx, n uint64) {
			t.Helper()
			k, r := historyOf(t, tx, n)
			if err := putJSON(tx, store.BucketDirHistory, k+"0", r); err != nil {
				t.Fatal(err)
			}
		}, chain.Extra},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			people := f.ouID(t, "ou=people,dc=example,dc=org")
			f.user(t, "alice", people)
			bob := f.user(t, "bob", people)
			if _, err := f.d.UpdateUser(bob.ID, UserInput{Title: sp("Lead")}, "Alice"); err != nil {
				t.Fatal(err)
			}
			head, err := f.d.HistoryHead()
			if err != nil {
				t.Fatal(err)
			}
			f.user(t, "cat", people)
			end := chain.Point{Day: "2026-12-14", Head: head}
			if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error { tt.edit(t, tx, head.N); return nil }); err != nil {
				t.Fatal(err)
			}
			st := f.check(t, end)
			if tt.reason == "" {
				if st.Bad != nil || st.Records == 0 {
					t.Fatalf("an untouched history: %+v, %+v", st, st.Bad)
				}
				if st := f.check(t, chain.Point{Day: "2026-12-14", Head: chain.Head{N: head.N, Hash: []byte("x")}}); st.Bad == nil || st.Bad.Reason != chain.Seal {
					t.Fatalf("against another end: %+v", st.Bad)
				}
				return
			}
			if st.Bad == nil || st.Bad.Reason != tt.reason || st.Bad.Number != head.N {
				t.Fatalf("mismatch = %+v, want %s at %d", st.Bad, tt.reason, head.N)
			}
			if tt.reason == chain.Changed && tt.name != "another_entry" && st.ID != bob.ID {
				t.Errorf("entry = %q", st.ID)
			}
		})
	}
}

// TestHistoryChain_AnonymiseAndTerm: the anonymisation of an author and
// the deletion of a year at the end of its term leave a chain that holds
// against the ends kept before. The records of the author lose the login
// also when it changed since, and those with the login of a time without
// such a user as well.
func TestHistoryChain_AnonymiseAndTerm(t *testing.T) {
	t.Parallel()
	for name, login := range map[string]*string{"same_login": nil, "new_login": sp("alice.adams")} {
		t.Run(name, func(t *testing.T) { t.Parallel(); anonymiseAndTerm(t, login) })
	}
}

func anonymiseAndTerm(t *testing.T, login *string) {
	t.Helper()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	alice := f.user(t, "alice", people)
	bob := f.user(t, "bob", people)
	var ends []chain.Point
	end := func() {
		t.Helper()
		h, err := f.d.HistoryHead()
		if err != nil {
			t.Fatal(err)
		}
		ends = append(ends, chain.Point{Day: f.now.Format(time.DateOnly), Head: h})
	}
	end()
	f.now = f.now.AddDate(1, 0, 0)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Title: sp("Lead")}, "Alice"); err != nil {
		t.Fatal(err)
	}
	end()
	if _, err := f.d.UpdateUser(alice.ID, UserInput{UID: login, Disabled: bp(true)}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.Anonymise(alice.ID, f.now); err != nil {
		t.Fatal(err)
	}
	hist, err := f.d.History(bob.ID)
	if err != nil || hist[0].By != alice.ID {
		t.Fatalf("author after the anonymisation: %+v, %v", hist, err)
	}
	if err := f.st.DirectoryView(func(tx *store.DirTx) error {
		return tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
			if strings.Contains(strings.ToLower(string(v)), "alice") && (login == nil || strings.Contains(string(v), alice.ID)) {
				t.Errorf("%s names the author: %s", k, v)
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if st := f.check(t, ends...); st.Bad != nil {
		t.Fatalf("after the anonymisation: %+v", st.Bad)
	}
	if login == nil {
		// Nobody but a note of the chain may give a record another author.
		f.forgedAuthor(t, alice.ID)
	}
	before := f.check(t).Records
	n, err := f.d.PruneHistory(f.now.AddDate(0, 0, -1))
	if err != nil || n == 0 || n == before {
		t.Fatalf("pruned %d of %d, %v", n, before, err)
	}
	if st := f.check(t, ends...); st.Bad != nil || st.Records != before-n {
		t.Fatalf("after the term: %+v, %+v", st, st.Bad)
	}
}

// forgedAuthor gives the newest record of the system the author id and
// takes it back.
func (f *fixture) forgedAuthor(t *testing.T, id string) {
	t.Helper()
	var key string
	var old histRecord
	put := func(r histRecord) {
		t.Helper()
		if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error { return putJSON(tx, store.BucketDirHistory, key, r) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.st.DirectoryView(func(tx *store.DirTx) error {
		return tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
			var r histRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if r.By == "admin" {
				key, old = k, r
			}
			return nil
		})
	}); err != nil || key == "" {
		t.Fatalf("no record of admin, %v", err)
	}
	forged := old
	forged.By, forged.NameSalt = id, nil
	put(forged)
	if st := f.check(t); st.Bad == nil || st.Bad.Reason != chain.Changed || st.Bad.Number != old.N {
		t.Fatalf("a forged author: %+v", st.Bad)
	}
	put(old)
}

// TestHistoryChain_OlderRecords: the records written before the chain get
// their links in their order when the directory is loaded.
func TestHistoryChain_OlderRecords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	alice := f.user(t, "alice", people)
	bob := f.user(t, "bob", people)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Title: sp("Lead")}, "alice"); err != nil {
		t.Fatal(err)
	}
	want, err := f.d.History(bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		keys, err := tx.Keys(store.BucketDirChain)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if err := tx.Delete(store.BucketDirChain, k); err != nil {
				return err
			}
		}
		recs := map[string]Change{}
		if err := tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
			var c Change
			err := json.Unmarshal(v, &c)
			recs[k] = c
			return err
		}); err != nil {
			return err
		}
		for k, c := range recs {
			if err := putJSON(tx, store.BucketDirHistory, k, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := f.check(t); st.Bad == nil {
		t.Fatal("a history without a chain passes the check")
	}
	if err := f.d.Load(); err != nil {
		t.Fatal(err)
	}
	if st := f.check(t); st.Bad != nil {
		t.Fatalf("after the load: %+v", st.Bad)
	}
	got, err := f.d.History(bob.ID)
	if err != nil || len(got) != len(want) || got[0].By != "alice" || !got[0].At.Equal(want[0].At) {
		t.Fatalf("history = %+v, want %+v, %v", got, want, err)
	}
	if err := f.st.DirectoryView(func(tx *store.DirTx) error {
		var last uint64
		return tx.ForEachPrefix(store.BucketDirHistory, bob.ID+"/", func(_ string, v []byte) error {
			var r histRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if r.N <= last || r.By == "alice" && r.Author != alice.ID {
				t.Errorf("record %d by %s: author %q after %d", r.N, r.By, r.Author, last)
			}
			last = r.N
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}
