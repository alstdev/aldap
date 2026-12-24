package privacy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// chainFixture is a log with six entries of four people: numbers 2-7,
// since the note that begins the chain is number 1.
func chainFixture(t *testing.T) (*fixture, *Log) {
	t.Helper()
	f := newFixture(t, ModeVault)
	for i, e := range []struct{ key, action, by string }{
		{"k1", ActChange, "admin"}, {"k2", ActView, "admin"}, {"k1", ActDelete, ""},
		{"k3", ActExport, "other"}, {"k2", ActRestrict, "admin"}, {"k4", ActCollect, ""},
	} {
		f.now = f.now.Add(time.Duration(i+1) * time.Minute)
		if err := f.log.Record(e.key, LogEntry{Action: e.action, What: []string{"title"}, By: e.by, Purpose: PurposeAccount}); err != nil {
			t.Fatal(err)
		}
	}
	return f, f.log
}

// entryOf finds the entry with the number n.
func entryOf(t *testing.T, tx *store.Tx, n uint64) (string, logRecord) {
	t.Helper()
	var key string
	var out logRecord
	if err := tx.ForEach(store.BucketPrivacyLog, func(k string, v []byte) error {
		var r logRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return err
		}
		if r.N == n {
			key, out = k, r
		}
		return nil
	}); err != nil || key == "" {
		t.Fatalf("entry %d not found, %v", n, err)
	}
	return key, out
}

func linkOf(t *testing.T, tx *store.Tx, n uint64) (string, chain.Link) {
	t.Helper()
	key := fmt.Sprintf("%016x", n)
	raw, err := tx.Get(store.BucketPrivacyChain, key)
	if err != nil {
		t.Fatal(err)
	}
	var l chain.Link
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	return key, l
}

func putRecord(t *testing.T, tx *store.Tx, bucket, key string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err == nil {
		err = tx.Put(bucket, key, raw)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func check(t *testing.T, l *Log, seals ...chain.Point) LogState {
	t.Helper()
	st, err := l.Check(seals)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// relink writes the links from number n on anew, as someone who holds the
// key of the store could: the chain follows, only a seal tells.
func relink(t *testing.T, tx *store.Tx, n uint64) {
	t.Helper()
	var prev []byte
	if n > 1 {
		_, before := linkOf(t, tx, n-1)
		prev = before.Hash()
	}
	for ; ; n++ {
		key := fmt.Sprintf("%016x", n)
		raw, err := tx.Get(store.BucketPrivacyChain, key)
		if err != nil {
			break
		}
		var l chain.Link
		if err := json.Unmarshal(raw, &l); err != nil {
			t.Fatal(err)
		}
		l.Prev = prev
		if !l.Note() {
			k, r := entryOf(t, tx, n)
			account, _ := SplitLogKey(k)
			if l.Body, err = r.body(account); err != nil {
				t.Fatal(err)
			}
		}
		putRecord(t, tx, store.BucketPrivacyChain, key, l)
		prev = l.Hash()
		putRecord(t, tx, store.BucketPrivacyChain, "head", chain.Head{N: n, Hash: prev})
	}
}

// TestLogChain_Tampering covers scenario 452: the check names the first
// entry that was changed, taken out or moved, and a seal finds a chain
// written anew.
func TestLogChain_Tampering(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		edit   func(t *testing.T, tx *store.Tx)
		reason string
		number uint64
		to     uint64
		key    string
	}{
		{name: "untouched", edit: func(*testing.T, *store.Tx) {}},
		{name: "changed_author", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, r := entryOf(t, tx, 3)
			r.By = "someone"
			putRecord(t, tx, store.BucketPrivacyLog, k, r)
		}, reason: chain.Changed, number: 3, key: "k2"},
		{name: "another_person", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, r := entryOf(t, tx, 5)
			putRecord(t, tx, store.BucketPrivacyLog, "k9"+strings.TrimPrefix(k, "k3"), r)
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				t.Fatal(err)
			}
		}, reason: chain.Changed, number: 5, key: "k9"},
		{name: "taken_out", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, _ := entryOf(t, tx, 4)
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				t.Fatal(err)
			}
		}, reason: chain.Missing, number: 4},
		{name: "taken_out_with_link", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, _ := entryOf(t, tx, 4)
			lk, _ := linkOf(t, tx, 4)
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				t.Fatal(err)
			}
			if err := tx.Delete(store.BucketPrivacyChain, lk); err != nil {
				t.Fatal(err)
			}
		}, reason: chain.Missing, number: 4},
		{name: "last_with_link", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, _ := entryOf(t, tx, 7)
			lk, _ := linkOf(t, tx, 7)
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				t.Fatal(err)
			}
			if err := tx.Delete(store.BucketPrivacyChain, lk); err != nil {
				t.Fatal(err)
			}
		}, reason: chain.Missing, number: 7},
		{name: "last_with_link_and_end", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, _ := entryOf(t, tx, 7)
			lk, _ := linkOf(t, tx, 7)
			_, before := linkOf(t, tx, 6)
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				t.Fatal(err)
			}
			if err := tx.Delete(store.BucketPrivacyChain, lk); err != nil {
				t.Fatal(err)
			}
			putRecord(t, tx, store.BucketPrivacyChain, "head", chain.Head{N: 6, Hash: before.Hash()})
		}, reason: chain.Short, number: 7, to: 7},
		{name: "swapped", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			ka, a := entryOf(t, tx, 3)
			kb, b := entryOf(t, tx, 6)
			a.N, b.N = b.N, a.N
			putRecord(t, tx, store.BucketPrivacyLog, ka, a)
			putRecord(t, tx, store.BucketPrivacyLog, kb, b)
		}, reason: chain.Changed, number: 3, key: "k2"},
		{name: "swapped_links", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			ka, a := linkOf(t, tx, 4)
			kb, b := linkOf(t, tx, 5)
			a.N, b.N = b.N, a.N
			putRecord(t, tx, store.BucketPrivacyChain, ka, b)
			putRecord(t, tx, store.BucketPrivacyChain, kb, a)
		}, reason: chain.Changed, number: 4, key: "k1"},
		{name: "added", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			_, r := entryOf(t, tx, 5)
			putRecord(t, tx, store.BucketPrivacyLog, "k5\x00001\x00aa", r)
		}, reason: chain.Extra, number: 5},
		{name: "added_without_number", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			putRecord(t, tx, store.BucketPrivacyLog, "k5\x00001\x00aa", LogEntry{Action: ActView, Purpose: PurposeAccount})
		}, reason: chain.Extra, key: "k5"},
		{name: "entry_and_link_changed", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, r := entryOf(t, tx, 4)
			r.What = []string{"mail"}
			putRecord(t, tx, store.BucketPrivacyLog, k, r)
			lk, l := linkOf(t, tx, 4)
			var err error
			if l.Body, err = r.body("k1"); err != nil {
				t.Fatal(err)
			}
			putRecord(t, tx, store.BucketPrivacyChain, lk, l)
		}, reason: chain.Changed, number: 4, key: "k1"},
		{name: "false_note_of_removal", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, _ := entryOf(t, tx, 3)
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				t.Fatal(err)
			}
			w, err := chain.Open(tx, store.BucketPrivacyChain)
			if err == nil {
				err = w.Note(time.Now(), noteRemoved, removedNote{Numbers: []uint64{3}})
			}
			if err == nil {
				err = w.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
		}, reason: chain.Missing, number: 3},
		{name: "written_anew", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			k, r := entryOf(t, tx, 5)
			r.By = "someone"
			putRecord(t, tx, store.BucketPrivacyLog, k, r)
			relink(t, tx, 5)
		}, reason: chain.Seal, number: 4, to: 7},
		{name: "chain_begun_anew", edit: func(t *testing.T, tx *store.Tx) {
			t.Helper()
			keys, err := tx.Keys(store.BucketPrivacyChain)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range keys {
				if err := tx.Delete(store.BucketPrivacyChain, k); err != nil {
					t.Fatal(err)
				}
			}
			w, err := (&Log{now: time.Now}).open(tx)
			if err == nil {
				err = w.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
		}, reason: chain.Seal, number: 1, to: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, l := chainFixture(t)
			// The seals of two days: after number 3 and after the last.
			var seals []chain.Point
			if err := f.st.DataView(func(tx *store.Tx) error {
				for i, n := range []uint64{3, 7} {
					_, ln := linkOf(t, tx, n)
					seals = append(seals, chain.Point{Day: fmt.Sprintf("2026-12-1%d", i+4), Head: chain.Head{N: n, Hash: ln.Hash()}})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := f.st.DataUpdate(func(tx *store.Tx) error { tt.edit(t, tx); return nil }); err != nil {
				t.Fatal(err)
			}
			st := check(t, l, seals...)
			if tt.reason == "" {
				if st.Bad != nil || st.Entries != 6 || st.Head.N != 7 || st.Key != "" {
					t.Fatalf("an untouched log: %+v, %+v", st, st.Bad)
				}
				return
			}
			if st.Bad == nil || st.Bad.Reason != tt.reason || st.Bad.Number != tt.number || st.Bad.To != tt.to {
				t.Fatalf("mismatch = %+v, want %s at %d-%d", st.Bad, tt.reason, tt.number, tt.to)
			}
			if tt.key != "" && st.Key != tt.key {
				t.Errorf("person = %q, want %q", st.Key, tt.key)
			}
		})
	}
}

// TestLogChain_TermAndAccounts: the deletion of a year at the end of its
// term, an account without traces that left the copies and a move of the
// account keys leave a chain that holds against the seals made before.
func TestLogChain_TermAndAccounts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	f.now = time.Date(2024, 11, 30, 12, 0, 0, 0, time.UTC)
	rec := func(key, action string) {
		t.Helper()
		f.now = f.now.Add(time.Minute)
		if err := f.log.Record(key, LogEntry{Action: action, By: "admin", Purpose: PurposeAccount}); err != nil {
			t.Fatal(err)
		}
	}
	var seals []chain.Point
	seal := func() {
		t.Helper()
		h, err := f.log.Seal(nil)
		if err != nil {
			t.Fatal(err)
		}
		seals = append(seals, chain.Point{Day: f.now.Format(time.DateOnly), Head: h})
	}
	holds := func(entries int) LogState {
		t.Helper()
		st := check(t, f.log, seals...)
		if st.Bad != nil || st.Entries != entries {
			t.Fatalf("state = %+v, mismatch %+v, want %d entries", st, st.Bad, entries)
		}
		return st
	}
	rec("k1", ActChange)
	seal()
	rec("k2", ActView)
	f.now = f.now.AddDate(0, 0, 1)
	seal()
	f.now = time.Date(2025, 2, 1, 12, 0, 0, 0, time.UTC)
	if _, err := f.log.Collect([]string{"k3", "k4"}, CollectCopy); err != nil {
		t.Fatal(err)
	}
	rec("k4", ActView)
	seal()
	holds(5)

	// k3 left the copies and has no other entry; k4 keeps its log.
	if n, err := f.log.ForgetCollected([]string{"k3", "k4", "", "k7"}); err != nil || n != 1 {
		t.Fatalf("forgotten = %d, %v", n, err)
	}
	if st := holds(4); st.Removed != 1 {
		t.Fatalf("removed = %d", st.Removed)
	}
	f.now = f.now.AddDate(0, 0, 1)
	seal()

	// The keys of the accounts move twice.
	moveKeys := func(from, to string) {
		t.Helper()
		var moves []store.Move
		if err := f.st.ForEachPrefix(store.BucketPrivacyLog, logPrefix(from), func(k string, _ []byte) error {
			moves = append(moves, store.Move{Bucket: store.BucketPrivacyLog, From: k, To: to + strings.TrimPrefix(k, from)})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.st.MoveKeysThen(moves, nil, func(tx *store.Tx, _ []store.Move) error {
			return f.log.Moved(tx, map[string]string{from: to})
		}); err != nil {
			t.Fatal(err)
		}
	}
	moveKeys("k4", "m4")
	rec("m4", ActChange)
	moveKeys("m4", "n4")
	holds(5)
	if e, err := f.log.Entries("n4"); err != nil || len(e) != 3 {
		t.Fatalf("entries after the moves: %d, %v", len(e), err)
	}

	// The year 2024 goes, with a checkpoint; its seals still match.
	f.now = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	if n, err := f.log.Prune(RetentionCut(f.now)); err != nil || n != 2 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	st := holds(3)
	if len(seals) != 4 || st.Head.N <= seals[3].N {
		t.Fatalf("end = %d", st.Head.N)
	}
	// A year deleted before its term is found by its seals.
	if n, err := f.log.Prune(time.Date(2025, 1, 15, 0, 0, 0, 0, time.UTC)); err != nil || n != 0 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if err := f.st.DataUpdate(func(tx *store.Tx) error {
		w, err := chain.Open(tx, store.BucketPrivacyChain)
		if err != nil {
			return err
		}
		last, err := w.Cut(f.now)
		if err != nil {
			return err
		}
		if _, err := deleteUpTo(tx, last); err != nil {
			return err
		}
		// Someone says the limit was the start of 2025.
		var cut chain.Cut
		raw, err := tx.Get(store.BucketPrivacyChain, "start")
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &cut); err != nil {
			return err
		}
		cut.Before = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		putRecord(t, tx, store.BucketPrivacyChain, "start", cut)
		return w.Close()
	}); err != nil {
		t.Fatal(err)
	}
	if st := check(t, f.log, seals...); st.Bad == nil || st.Bad.Reason != chain.Early || st.Bad.Date != seals[2].Day {
		t.Fatalf("a year deleted early: %+v", st.Bad)
	}
}

// TestLogChain_OlderEntries: the entries written before the chain get
// their links, the oldest first, and keep their values.
func TestLogChain_OlderEntries(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	t0 := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	for i, key := range []string{"b", "a", "c"} {
		k, err := entryKey(key, t0.Add(-time.Duration(i)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(LogEntry{Time: t0.Add(-time.Duration(i) * time.Hour), Action: ActView, By: "admin", Role: "viewer", Purpose: PurposeAccount})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.Put(store.BucketPrivacyLog, k, raw); err != nil {
			t.Fatal(err)
		}
	}
	if st := check(t, f.log); st.Bad == nil {
		t.Fatal("entries without a chain pass the check")
	}
	for range 2 { // begun once
		if err := f.log.Start(); err != nil {
			t.Fatal(err)
		}
	}
	st := check(t, f.log)
	if st.Bad != nil || st.Entries != 3 || st.Head.N != 4 {
		t.Fatalf("state = %+v, %+v", st, st.Bad)
	}
	if err := f.st.DataView(func(tx *store.Tx) error {
		for n, want := range map[uint64]string{1: "c", 2: "a", 3: "b"} {
			if k, _ := entryOf(t, tx, n); !strings.HasPrefix(k, logPrefix(want)) {
				t.Errorf("number %d belongs to %q", n, k)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if e, err := f.log.Entries("a"); err != nil || len(e) != 1 || e[0].Role != "viewer" || !e[0].Time.Equal(t0.Add(-time.Hour)) {
		t.Fatalf("entry = %+v, %v", e, err)
	}
	if err := (*Log)(nil).Start(); err != nil {
		t.Fatal(err)
	}
}

// TestLog_ViewsApart: a view of one thing never hides a view of another,
// and a view whose entry was not written is recorded by the next one.
func TestLog_ViewsApart(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	view := func(what ...string) error {
		return f.log.Record("k1", LogEntry{Action: ActView, What: what, By: "viewer", Purpose: PurposeAccount})
	}
	st := f.log.st
	f.log.st = failingLog{f.st}
	if err := view(); err == nil {
		t.Fatal("a view recorded without the store")
	}
	f.log.st = st
	for _, what := range [][]string{nil, nil, {"signin_history"}, {"signin_history"}, {"a", "b"}} {
		if err := view(what...); err != nil {
			t.Fatal(err)
		}
	}
	all, err := f.log.Entries("k1")
	if err != nil || len(all) != 3 {
		t.Fatalf("entries = %+v, %v", all, err)
	}
}
