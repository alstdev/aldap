package signin

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
)

// TestKept_EveryKind: a kind of the schema is kept in the store, or it is
// named with a reason.
func TestKept_EveryKind(t *testing.T) {
	schema, err := schematest.Load()
	if err != nil {
		t.Fatal(err)
	}
	kinds := schema.EventKinds()
	if len(kinds) < 80 {
		t.Fatalf("only %d kinds in the schema", len(kinds))
	}
	for _, k := range kinds {
		f := newFixture(t)
		f.h.Note(rec(k, "alice", "mail", "192.0.2.10", t0))
		f.flush(t)
		got, err := f.h.Find(Query{All: true})
		if err != nil {
			t.Fatal(err)
		}
		if kept := len(got) == 1; kept == (Unkept[k] != "") || kept != slices.Contains(Kept(), k) {
			t.Errorf("%s: kept %v, the reason not to is %q", k, kept, Unkept[k])
		}
	}
	for k := range Unkept {
		if !slices.Contains(kinds, k) {
			t.Errorf("%s is no kind", k)
		}
	}
}

// TestHour_CountersBounded: the counters of an hour have one bound for all
// addresses, however many of them are refused.
func TestHour_CountersBounded(t *testing.T) {
	f := newFixture(t)
	const ips = 50000
	for i := range ips {
		ip := fmt.Sprintf("2001:db8::%x:%x", i>>16, i&0xffff)
		f.h.Note(refused(ratelimit.ReasonNegativeCache, "alice", ip, t0))
		f.h.Note(rec(events.BindFail, "alice", "mail", ip, t0))
		if i%1000 == 0 {
			f.flush(t)
		}
	}
	n := 0
	for _, c := range f.h.taken {
		n += len(c.by)
	}
	if most := 2*maxRefused + maxWrong; n > most || len(f.h.joined) > maxRefused+2 {
		t.Errorf("after %d addresses: %d counters and %d joined records", ips, n, len(f.h.joined))
	}
	f.flush(t)
	got, err := f.h.Find(Query{Limit: 1 << 20})
	if err != nil || len(got) != maxRefused+maxWrong+2 {
		t.Errorf("%d records, %v", len(got), err)
	}
}

// TestWrongPassword_AfterFlood: neither refusals nor wrong passwords for
// other names hide a wrong password that comes after them.
func TestWrongPassword_AfterFlood(t *testing.T) {
	wrong := func(f *fixture, ip string, n int) {
		for i := range n {
			f.h.Note(rec(events.BindFail, fmt.Sprint("n", i), "mail", ip, t0))
		}
	}
	for _, c := range []struct {
		name      string
		flood     func(f *fixture)
		from, key string
	}{
		{"wrong passwords of an application server", func(f *fixture) { wrong(f, "192.0.2.10", 1000) }, "192.0.2.10", ""},
		{"wrong passwords of six addresses", func(f *fixture) {
			for a := range 6 {
				wrong(f, fmt.Sprint("198.51.100.", a), 1000)
			}
		}, "203.0.113.5", ""},
		{"refusals before the password", func(f *fixture) {
			for a := range 10 {
				for i := range 2 * maxRefusedFrom {
					f.h.Note(refused("account_inactive", fmt.Sprint("n", i), fmt.Sprint("198.51.100.", a), t0))
				}
			}
		}, "198.51.100.1", ""},
		{"a full hour of unknown names, a known account", func(f *fixture) {
			for a := range 10 {
				wrong(f, fmt.Sprint("198.51.100.", a), maxWrongFrom)
			}
		}, "198.51.100.1", "key-of-victim"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.h.o.MaxPending, f.h.o.MaxPendingBytes = 1<<20, 1<<30
			c.flood(f)
			r := rec(events.BindFail, "victim", "mail", c.from, t0)
			r.Key = c.key
			f.h.Note(r)
			f.flush(t)
			got, err := f.h.Find(Query{Accounts: []string{"victim"}})
			if err != nil || len(got) != 1 || f.h.Dropped() != 0 {
				t.Errorf("the wrong password of victim: %d records, %d lost, %v", len(got), f.h.Dropped(), err)
			}
		})
	}
}

// TestWrongPassword_OneAccount: the wrong passwords of one account take no
// more than its own bound of an hour, so another account behind the same
// application server still has its records.
func TestWrongPassword_OneAccount(t *testing.T) {
	f := newFixture(t)
	wrong := func(who string, n int) {
		for range n {
			r := rec(events.BindFail, who, "mail", "192.0.2.10", t0)
			r.Key = "key-of-" + who
			f.h.Note(r)
		}
	}
	const n = 5 * maxWrongOf
	wrong("alice", n)
	wrong("bob", 3)
	f.flush(t)
	for who, want := range map[string]int{"alice": maxWrongOf, "bob": 3} {
		if got, err := f.h.Find(Query{Accounts: []string{who}}); err != nil || len(got) != want {
			t.Errorf("%s: %d records, want %d; %v", who, len(got), want, err)
		}
	}
	all, counted := f.every(t), 0
	for i := range all {
		counted += CountOf(&all[i])
	}
	if counted != n+3 {
		t.Errorf("%d wrong passwords are counted, want %d", counted, n+3)
	}
}

// TestPending_Bytes: the records that wait for a locked store have a bound
// in bytes too.
func TestPending_Bytes(t *testing.T) {
	f := newFixture(t)
	bus := events.NewBus(events.Options{Host: "h", Now: func() time.Time { return t0 }})
	long := strings.Repeat("x", 15<<10)
	const n = 3000
	for i := range n {
		f.h.Note(bus.Wrap(events.Event{Event: events.AdminAction, Data: map[string]any{"action": "dir_import", "id": i, "note": long}}))
	}
	size := 0
	for _, r := range f.h.pending {
		size += r.Size()
	}
	if size != f.h.bytes || size > f.h.o.MaxPendingBytes || len(f.h.pending) < 1000 {
		t.Errorf("%d records take %d bytes, counted %d", len(f.h.pending), size, f.h.bytes)
	}
	if got := uint64(len(f.h.pending)) + f.h.Dropped(); got != n {
		t.Errorf("%d records kept or lost of %d", got, n)
	}
	f.flush(t)
	if f.h.bytes != 0 {
		t.Errorf("%d bytes wait after a flush", f.h.bytes)
	}
}

// TestNote_SameEvents: the first of the same events of an hour is a record
// with its link at once, the rest are one more; a kind above its bound is
// one record with a count.
func TestNote_SameEvents(t *testing.T) {
	f := newFixture(t)
	event := func(kind, what string, at time.Time) {
		r := rec(kind, "", "", "192.0.2.10", at)
		r.Data = map[string]any{"what": what}
		f.h.Note(r)
	}
	for i := range 5 {
		event(events.InsecureConfig, "a", t0.Add(time.Duration(i)*time.Second))
	}
	event(events.InsecureConfig, "b", t0)
	got := f.every(t)
	if len(got) != 3 || got[0].Data[DataCount] != nil || fmt.Sprint(got[2].Data[DataCount]) != "4" && fmt.Sprint(got[1].Data[DataCount]) != "4" {
		t.Fatalf("records: %+v", got)
	}
	f.flush(t)
	if st := f.check(t, chain.CheckOptions{}); st.Bad != nil || st.Records != 3 || st.Held != 1 {
		t.Errorf("only the record that counts on has no link yet: %+v", st)
	}
	// An event that counts something itself is always a record of its own.
	for range 3 {
		r := rec(events.DataDeleted, "", "", "", t0)
		r.Data = map[string]any{"kind": "log", "count": 7}
		f.h.Note(r)
	}
	own := 0
	for _, r := range f.every(t) {
		if r.Event == events.DataDeleted && fmt.Sprint(r.Data[DataCount]) == "7" && CountOf(&r) == 1 {
			own++
		}
	}
	if own != 3 {
		t.Errorf("%d records with their own count, want 3", own)
	}
	for i := range maxOutside + 40 {
		event(events.OpDenied, fmt.Sprint(i), t0)
	}
	named, others := 0, ""
	for _, r := range f.every(t) {
		if r.Event != events.OpDenied {
			continue
		}
		if r.Data[DataOthers] == nil {
			named++
			continue
		}
		others += fmt.Sprint(r.Data[DataCount], r.ClientIP)
	}
	if named != maxOutside || others != "40" {
		t.Errorf("%d records of their own, the others: %s", named, others)
	}
}

// TestDays_Unknown: until the term is known the records wait; with 0 days
// none is kept.
func TestDays_Unknown(t *testing.T) {
	f := newFixture(t)
	f.days.Store(-1)
	f.h.Note(rec(events.Startup, "", "", "", t0))
	f.flush(t)
	n := 0
	if err := f.st.ForEach(store.BucketSigninHistory, func(string, []byte) error { n++; return nil }); err != nil || n != 0 || f.h.Kept() {
		t.Fatalf("%d records written before the term is known, %v", n, err)
	}
	f.days.Store(365)
	f.flush(t)
	if got := f.every(t); len(got) != 1 || got[0].Event != events.Startup {
		t.Errorf("records: %+v", got)
	}
	f.days.Store(0)
	f.h.Note(rec(events.Shutdown, "", "", "", t0))
	f.flush(t)
	f.days.Store(365)
	f.flush(t)
	if got := f.every(t); len(got) != 1 {
		t.Errorf("with a term of 0 days a record is kept: %+v", got)
	}
}

// TestForget_Events: an anonymisation takes the name of a person out of
// the events about them and out of those they caused; the names of others
// stay, and the chain holds. A record changed after that does not match.
func TestForget_Events(t *testing.T) {
	f := newFixture(t)
	f.h.o.KeyOf = func(r *events.Record) string {
		if strings.EqualFold(r.Subject, "bob") {
			return "k-bob"
		}
		return ""
	}
	bus := events.NewBus(events.Options{Host: "h", Now: func() time.Time { return t0 }})
	note := func(e events.Event) { f.h.Note(bus.Wrap(e)) }
	note(events.Event{Event: events.AdminAction, Data: map[string]any{"action": "account_lock", "target": "account:bob", "by": "alice"}})
	note(events.Event{Event: events.PasswordSet, Account: "BOB", Data: map[string]any{"by": "alice", "via": "link"}})
	note(events.Event{Event: events.AdminAction, Data: map[string]any{"action": "account_lock", "target": "account:carol", "by": "bob"}})
	note(events.Event{Event: events.AdminAction, Data: map[string]any{"action": "account_lock", "target": "account:unknown", "by": "alice"}})
	note(events.Event{Event: events.OpDenied, Account: "bob", Data: map[string]any{"op": "modify", "base": "uid=bob,ou=people,dc=example,dc=org", "filter": "(uid=bob)"}})
	f.flush(t)
	if got, err := f.h.Find(Query{All: true, Keys: []string{"k-bob"}, Keyed: true}); err != nil || len(got) != 3 {
		t.Fatalf("events about the person: %+v, %v", got, err)
	}
	forget := func(name, key string, want int) {
		t.Helper()
		if n, err := f.h.Forget(Query{Accounts: []string{name}, Keys: []string{key}}); err != nil || n != want {
			t.Fatalf("%s: %d records changed, %v", name, n, err)
		}
		raw := f.raw(t)
		if strings.Contains(strings.ToLower(raw), name) {
			t.Errorf("%s is still named:\n%s", name, raw)
		}
		if st := f.check(t, chain.CheckOptions{}); st.Bad != nil || st.Records != 5 {
			t.Errorf("the check after %s: %+v", name, st)
		}
	}
	forget("bob", "k-bob", 4)
	if raw := f.raw(t); strings.Count(raw, `"by":"alice"`) != 3 || !strings.Contains(raw, "account:carol") {
		t.Errorf("the names of others:\n%s", raw)
	}
	// Another name in the place of one that stayed.
	f.rewrite(t, `"by":"alice"`, `"by":"mallory"`)
	if st := f.check(t, chain.CheckOptions{}); st.Bad == nil {
		t.Error("a name put in after an anonymisation matches")
	}
	f.rewrite(t, `"by":"mallory"`, `"by":"alice"`)
	forget("alice", "k-alice", 3)
	forget("carol", "k-carol", 1)
}

// TestMoved_Events: the events about a person follow the account to a new
// record key.
func TestMoved_Events(t *testing.T) {
	f := newFixture(t)
	r := rec(events.PasswordSet, "bob", "", "", t0)
	r.Key = "former"
	r.Data = map[string]any{"by": "alice"}
	f.h.Note(r)
	f.flush(t)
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
			if key, err := RecordAccount(raw); err != nil || key != "former" {
				return errors.Join(err, fmt.Errorf("the key %q", key))
			}
			if raw, err = MovedRecord("present")(raw); err != nil {
				return err
			}
			if err := tx.Put(store.BucketSigninHistory, k, raw); err != nil {
				return err
			}
		}
		return Moved(tx, t0, map[string]string{"former": "present"})
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.h.Find(Query{All: true, Keys: []string{"present"}, Keyed: true}); err != nil || len(got) != 1 {
		t.Errorf("under the new key: %+v, %v", got, err)
	}
	if st := f.check(t, chain.CheckOptions{}); st.Bad != nil {
		t.Errorf("the check: %+v", st)
	}
}

// every is every record of the store, whatever its kind.
func (f *fixture) every(t *testing.T) []events.Record {
	t.Helper()
	got, err := f.h.Find(Query{All: true, Limit: 100000})
	if err != nil {
		t.Fatal(err)
	}
	return got
}
