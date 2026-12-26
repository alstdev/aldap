package signin

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/store"
)

func (f *fixture) check(t *testing.T, o chain.CheckOptions) chain.State {
	t.Helper()
	if o.Lawful.IsZero() {
		o.Lawful = f.now.AddDate(0, 0, -int(f.days.Load()))
	}
	st, err := f.h.Check(o)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (f *fixture) end(t *testing.T) chain.Point {
	t.Helper()
	_, head, ok, err := f.h.ChainEnd()
	if err != nil || !ok {
		t.Fatalf("the end of the chain: %v, %v", ok, err)
	}
	return chain.Point{Day: f.now.Format(time.RFC3339), At: f.now, Head: head}
}

// rewrite changes the first stored record that has the text from.
func (f *fixture) rewrite(t *testing.T, from, to string) {
	t.Helper()
	if err := f.st.DataUpdate(func(tx *store.Tx) error {
		keys, err := tx.Keys(store.BucketSigninHistory)
		if err != nil {
			return err
		}
		for _, k := range keys {
			raw, err := tx.Get(store.BucketSigninHistory, k)
			if err != nil {
				return err
			}
			if strings.Contains(string(raw), from) {
				return tx.Put(store.BucketSigninHistory, k, []byte(strings.Replace(string(raw), from, to, 1)))
			}
		}
		t.Errorf("no record has %s", from)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// set puts a field into the first stored record that names nobody.
func (f *fixture) set(t *testing.T, field, value string) (undo func()) {
	t.Helper()
	var key string
	var was []byte
	if err := f.st.DataUpdate(func(tx *store.Tx) error {
		keys, err := tx.Keys(store.BucketSigninHistory)
		if err != nil {
			return err
		}
		for _, k := range keys {
			raw, err := tx.Get(store.BucketSigninHistory, k)
			if err != nil {
				return err
			}
			all := map[string]any{}
			if err := json.Unmarshal(raw, &all); err != nil {
				return err
			}
			if _, named := all["account_key"]; named {
				continue
			}
			key, was, all[field] = k, bytes.Clone(raw), value
			if raw, err = json.Marshal(all); err != nil {
				return err
			}
			return tx.Put(store.BucketSigninHistory, k, raw)
		}
		t.Error("every record names a person")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := f.st.DataUpdate(func(tx *store.Tx) error { return tx.Put(store.BucketSigninHistory, key, was) }); err != nil {
			t.Fatal(err)
		}
	}
}

func bad(st chain.State) string {
	if st.Bad == nil {
		return ""
	}
	return st.Bad.Reason
}

// TestChain_Hour is TESTING.md 483: a sign-in that still counts is
// unfinished until its hour is over, and is fixed from then on; failures
// have their link at once.
func TestChain_Hour(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0))
	f.h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0))
	f.flush(t)
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0.Add(time.Minute)))
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != "" || st.Records != 2 || st.Held != 1 {
		t.Fatalf("within the hour: %+v", st)
	}
	f.now = t0.Add(56 * time.Minute) // 11:01
	f.flush(t)
	st := f.check(t, chain.CheckOptions{})
	if bad(st) != "" || st.Held != 0 || st.Records != 2 {
		t.Fatalf("after the hour: %+v", st)
	}
	n := st.Head.N
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{}); st.Head.N != n {
		t.Errorf("a quiet flush added %d links", st.Head.N-n)
	}
	f.rewrite(t, `"count":2`, `"count":1`)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != chain.Changed {
		t.Errorf("a count changed after its hour: %+v", st)
	}
}

// TestChain_Restart: a program that ended within the hour left its joined
// records unfinished; the next one finishes them. A program that stops in
// order finishes them itself.
func TestChain_Restart(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0))
	f.flush(t)
	f.open(t)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != "" || st.Held != 1 {
		t.Fatalf("after the end of the program: %+v", st)
	}
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0.Add(time.Minute)))
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != "" || st.Held != 1 || st.Records != 2 {
		t.Fatalf("a new program: %+v", st)
	}
	if err := f.h.Settle(); err != nil {
		t.Fatal(err)
	}
	st := f.check(t, chain.CheckOptions{})
	if bad(st) != "" || st.Held != 0 || st.Records != 2 {
		t.Fatalf("stopped in order: %+v", st)
	}
	seal := f.end(t)
	f.open(t)
	f.h.Note(rec(events.Lock, "alice", "wiki", "", t0.Add(2*time.Minute)))
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{Points: []chain.Point{seal}}); bad(st) != "" || st.Records != 3 {
		t.Errorf("against the seal of the program before: %+v", st)
	}
}

// TestChain_Tampering is TESTING.md 482 for the sign-in history: a record
// changed, deleted or added behind the program is found, with the account
// it is about.
func TestChain_Tampering(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		do     func(t *testing.T, f *fixture)
		reason string
		who    string
	}{
		"untouched": {func(*testing.T, *fixture) {}, "", ""},
		"address": {func(t *testing.T, f *fixture) {
			t.Helper()
			f.rewrite(t, "192.0.2.66", "192.0.2.10")
		}, chain.Changed, "ka"},
		"result": {func(t *testing.T, f *fixture) {
			t.Helper()
			f.rewrite(t, `"event":"bind_fail"`, `"event":"bind_blocked"`)
		}, chain.Changed, "ka"},
		"account": {func(t *testing.T, f *fixture) {
			t.Helper()
			f.rewrite(t, `"account":"bob"`, `"account":"eve"`)
		}, chain.Changed, "kb"},
		"key of the account": {func(t *testing.T, f *fixture) {
			t.Helper()
			f.rewrite(t, `"account_key":"kb"`, `"account_key":"kc"`)
		}, chain.Changed, "kc"},
		"a field of a later version": {func(t *testing.T, f *fixture) {
			t.Helper()
			f.rewrite(t, `"account":"bob"`, `"account":"bob","more":1`)
		}, chain.Changed, "kb"},
		"deleted": {func(t *testing.T, f *fixture) {
			t.Helper()
			if err := f.st.DataUpdate(func(tx *store.Tx) error {
				keys, err := tx.Keys(store.BucketSigninHistory)
				if err != nil {
					return err
				}
				return tx.Delete(store.BucketSigninHistory, keys[1])
			}); err != nil {
				t.Fatal(err)
			}
		}, chain.Missing, ""},
		"added": {func(t *testing.T, f *fixture) {
			t.Helper()
			raw, err := json.Marshal(stored{Record: rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0)})
			if err != nil {
				t.Fatal(err)
			}
			if err := f.st.DataUpdate(func(tx *store.Tx) error { return tx.Put(store.BucketSigninHistory, "zz", raw) }); err != nil {
				t.Fatal(err)
			}
		}, chain.Extra, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.h.Note(keyed("ka", rec(events.BindFail, "alice", "wiki", "192.0.2.66", t0)))
			f.h.Note(keyed("kb", rec(events.BindOK, "bob", "wiki", "192.0.2.10", t0.Add(time.Second))))
			f.h.Note(rec(events.BindFail, "nobody", "wiki", "192.0.2.10", t0.Add(2*time.Second)))
			if err := f.h.Settle(); err != nil {
				t.Fatal(err)
			}
			tt.do(t, f)
			if st := f.check(t, chain.CheckOptions{}); bad(st) != tt.reason || st.Account != tt.who {
				t.Errorf("%+v of %q, want %q of %q", st.Bad, st.Account, tt.reason, tt.who)
			}
		})
	}
}

// TestChain_People: an anonymisation and a move of the keys keep the chain
// and its seals; records deleted at the end of the term do too.
func TestChain_People(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.h.Note(keyed("ka", rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0)))
	f.h.Note(keyed("ka", rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0)))
	f.h.Note(keyed("kb", rec(events.BindFail, "bob", "wiki", "192.0.2.10", t0)))
	if err := f.h.Settle(); err != nil {
		t.Fatal(err)
	}
	var seals []chain.Point
	matches := func(what string) {
		t.Helper()
		if st := f.check(t, chain.CheckOptions{Points: seals}); bad(st) != "" {
			t.Fatalf("%s: %+v", what, st.Bad)
		}
		seals = append(seals, f.end(t))
	}
	matches("as written")
	if err := f.st.DataUpdate(func(tx *store.Tx) error {
		keys, err := tx.Keys(store.BucketSigninHistory)
		if err != nil {
			return err
		}
		for _, k := range keys {
			raw, err := tx.Get(store.BucketSigninHistory, k)
			if err != nil {
				return err
			}
			if key, err := RecordAccount(raw); err != nil || key != "kb" {
				continue
			}
			if raw, err = MovedRecord("kb2")(raw); err != nil {
				return err
			}
			if err := tx.Put(store.BucketSigninHistory, k, raw); err != nil {
				return err
			}
		}
		return Moved(tx, f.now, map[string]string{"kb": "kb2"})
	}); err != nil {
		t.Fatal(err)
	}
	matches("moved to another key")
	if n, err := f.h.Forget(Query{Accounts: []string{"alice"}, Keys: []string{"ka"}}); err != nil || n != 2 {
		t.Fatalf("%d anonymised, %v", n, err)
	}
	matches("anonymised")
	undo := f.set(t, "account", "eve")
	if st := f.check(t, chain.CheckOptions{Points: seals}); bad(st) != chain.Changed {
		t.Errorf("a name put into an anonymised record: %+v", st.Bad)
	}
	undo()
	undo = f.set(t, "account_key", "kb2")
	if st := f.check(t, chain.CheckOptions{Points: seals}); bad(st) != chain.Changed {
		t.Errorf("a person put into an anonymised record: %+v", st.Bad)
	}
	undo()
	matches("as it was")
	f.now = t0.AddDate(0, 0, 91)
	f.h.Note(rec(events.BindFail, "late", "wiki", "192.0.2.10", f.now))
	f.flush(t)
	if n, err := f.h.Prune(f.now, 90); err != nil || n != 3 {
		t.Fatalf("%d deleted, %v", n, err)
	}
	if st := f.check(t, chain.CheckOptions{Points: seals}); bad(st) != "" || st.Records != 1 {
		t.Errorf("after the term: %+v", st)
	}
	// The same deletion while the term is a year: early.
	if st := f.check(t, chain.CheckOptions{Points: seals, Kept: 1, Lawful: f.now.AddDate(-1, 0, 0)}); bad(st) != chain.Early {
		t.Errorf("before the term: %+v", st.Bad)
	}
}

// TestChain_Lost: records that did not reach the history are named by its
// chain, those lost on the way to it too.
func TestChain_Lost(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	missed := uint64(0)
	f.h = New(f.st, Options{Now: func() time.Time { return f.now }, Days: func() int { return 90 }, MaxPending: 2, Missed: func() uint64 { return missed }})
	for i := range 5 {
		f.h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0.Add(time.Duration(i)*time.Second)))
	}
	f.flush(t)
	missed = 4
	f.flush(t)
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != "" || st.Lost != 7 || st.Records != 2 || f.h.Dropped() != 7 {
		t.Errorf("%+v, %d dropped", st, f.h.Dropped())
	}
}

// TestChain_OlderRecords: the records of a version without the chain get
// their links with the first flush.
func TestChain_OlderRecords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if err := f.st.DataUpdate(func(tx *store.Tx) error {
		for i := range 5 {
			r := rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0.Add(time.Duration(i-10)*time.Hour))
			r.Data["name"] = "alice.adams" // not kept any more
			raw, err := json.Marshal(stored{Record: r})
			if err != nil {
				return err
			}
			if err := tx.Put(store.BucketSigninHistory, r.TS+r.ID, raw); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.h.Note(rec(events.BindFail, "bob", "wiki", "192.0.2.10", t0))
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != "" || st.Records != 6 || st.Head.N != 7 {
		t.Errorf("%+v", st)
	}
	f.rewrite(t, `"name":"alice.adams"`, `"name":"eve"`)
	if st := f.check(t, chain.CheckOptions{}); bad(st) != chain.Changed {
		t.Errorf("an older record changed: %+v", st.Bad)
	}
	f.rewrite(t, `"name":"eve"`, `"name":"alice.adams"`)
	if n, err := f.h.Forget(Query{Accounts: []string{"alice"}}); err != nil || n != 5 {
		t.Fatalf("%d anonymised, %v", n, err)
	}
	if st := f.check(t, chain.CheckOptions{}); bad(st) != "" || strings.Contains(f.raw(t), "alice") {
		t.Errorf("anonymised: %+v", st.Bad)
	}
}
