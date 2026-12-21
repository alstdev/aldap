package signin

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

type fixture struct {
	st   *store.Store
	dir  string
	h1   []byte
	h2   []byte
	days atomic.Int64
	h    *History
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: filepath.Join(t.TempDir(), "store"), h1: make([]byte, store.HalfBytes), h2: make([]byte, store.HalfBytes)}
	if _, err := rand.Read(f.h1); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(f.h2); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(f.dir, f.h1, f.h2); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	f.days.Store(90)
	return f
}

// open opens the store and a new history over it, as a restart does.
func (f *fixture) open(t *testing.T) {
	t.Helper()
	if f.st != nil {
		if err := f.st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(f.h1, f.h2); err != nil {
		t.Fatal(err)
	}
	f.st = st
	f.h = New(st, Options{Days: func() int { return int(f.days.Load()) }})
}

var t0 = time.Date(2026, 12, 21, 10, 5, 0, 0, time.UTC)

func rec(kind, account, profile, ip string, at time.Time) events.Record {
	return events.Record{Schema: events.SchemaID, TS: at.Format("2006-01-02T15:04:05.000Z07:00"), Time: at, ID: "01J" + fmt.Sprint(at.UnixNano()),
		Seq: 7, Event: kind, Level: events.LevelLow, Host: "h", Profile: profile, ClientIP: ip, Account: account, Data: map[string]any{}}
}

func (f *fixture) find(t *testing.T, q Query) []string {
	t.Helper()
	got, err := f.h.Find(q)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(got))
	for _, r := range got {
		s := r.Event + " " + r.Account + " " + r.Profile + " " + r.ClientIP
		if n, ok := r.Data[DataCount]; ok {
			s += fmt.Sprintf(" x%v", n)
		}
		if r.Seq != 0 {
			s += " seq"
		}
		out = append(out, s)
	}
	return out
}

func (f *fixture) flush(t *testing.T) {
	t.Helper()
	if err := f.h.Flush(); err != nil {
		t.Fatal(err)
	}
}

// TestHistory_JoinsSuccess: the successful sign-ins of one account into
// one application from one address within an hour are one record with
// their count; another address, application, hour or a failure is a
// record of its own. The records outlive a restart.
func TestHistory_JoinsSuccess(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for i := range 5 {
		f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0.Add(time.Duration(i)*time.Minute)))
		if i == 2 {
			f.flush(t) // a joined record already in the store keeps counting
		}
	}
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.11", t0.Add(6*time.Minute)))
	f.h.Note(rec(events.BindOK, "alice", "crm", "192.0.2.10", t0.Add(7*time.Minute)))
	f.h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0.Add(8*time.Minute)))
	f.h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0.Add(9*time.Minute)))
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0.Add(time.Hour)))
	f.h.Note(rec(events.Lock, "alice", "wiki", "", t0.Add(61*time.Minute)))
	f.h.Note(rec(events.WebLoginOK, "alice", "", "192.0.2.10", t0.Add(62*time.Minute)))
	f.h.Note(rec(events.Lockdown, "", "", "", t0.Add(63*time.Minute)))
	want := []string{
		"bind_ok alice wiki 192.0.2.10 x5", "bind_ok alice wiki 192.0.2.11 x1", "bind_ok alice crm 192.0.2.10 x1",
		"bind_fail alice wiki 192.0.2.10", "bind_fail alice wiki 192.0.2.10", "bind_ok alice wiki 192.0.2.10 x1",
		"lock alice wiki ", "web_login_ok alice  192.0.2.10 x1",
	}
	if got := f.find(t, Query{}); !slices.Equal(got, want) {
		t.Fatalf("before the store:\n%v\nwant\n%v", got, want)
	}
	f.flush(t)
	if got := f.find(t, Query{}); !slices.Equal(got, want) {
		t.Fatalf("in the store:\n%v\nwant\n%v", got, want)
	}
	f.open(t)
	if got := f.find(t, Query{}); !slices.Equal(got, want) {
		t.Fatalf("after a restart:\n%v\nwant\n%v", got, want)
	}
	got, err := f.h.Find(Query{Limit: 1, Until: t0.Add(time.Minute)})
	if err != nil || len(got) != 1 || got[0].Data[DataLast] != t0.Add(4*time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("the last sign-in of the joined record: %+v, %v", got, err)
	}
}

// TestHistory_Query: every selection, alone and together, and the
// newest records first cut by the limit.
func TestHistory_Query(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.h.Note(rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0))
	f.h.Note(rec(events.BindFail, "Alice", "wiki", "198.51.100.7", t0.Add(time.Minute)))
	f.h.Note(rec(events.BindBlocked, "bob", "crm", "198.51.100.8", t0.Add(2*time.Minute)))
	f.h.Note(rec(events.WebLoginFail, "bob", "", "203.0.113.5", t0.Add(3*time.Minute)))
	f.h.Note(rec(events.Unlock, "bob", "crm", "", t0.Add(4*time.Minute)))
	hashed := rec(events.BindFail, "", "wiki", "192.0.2.10", t0.Add(5*time.Minute))
	hashed.AccountHash = "abc123"
	f.h.Note(hashed)
	f.flush(t)
	for _, tt := range []struct {
		name string
		q    Query
		want int
	}{
		{"all", Query{}, 6},
		{"person without case", Query{Accounts: []string{"ALICE"}}, 2},
		{"person by hash", Query{Accounts: []string{"carol"}, Hashes: []string{"abc123"}}, 1},
		{"address", Query{Address: netip.MustParsePrefix("198.51.100.7/32")}, 1},
		{"network", Query{Address: netip.MustParsePrefix("198.51.100.0/24")}, 2},
		{"application", Query{App: "crm"}, 2},
		{"result fail", Query{Result: ResultFail}, 3},
		{"result blocked", Query{Result: ResultBlocked}, 1},
		{"result unlock", Query{Result: ResultUnlock}, 1},
		{"types", Query{Types: []string{events.WebLoginFail}}, 1},
		{"since", Query{Since: t0.Add(3 * time.Minute)}, 3},
		{"until", Query{Until: t0.Add(2 * time.Minute)}, 2},
		{"period", Query{Since: t0.Add(time.Minute), Until: t0.Add(3 * time.Minute)}, 2},
		{"together", Query{Accounts: []string{"bob"}, App: "crm", Result: ResultBlocked, Since: t0}, 1},
		{"nothing", Query{Accounts: []string{"dan"}}, 0},
	} {
		if got := f.find(t, tt.q); len(got) != tt.want {
			t.Errorf("%s: %d records %v, want %d", tt.name, len(got), got, tt.want)
		}
	}
	if got := f.find(t, Query{Limit: 2}); !slices.Equal(got, []string{"unlock bob crm ", "bind_fail  wiki 192.0.2.10"}) {
		t.Errorf("the newest two, oldest first: %v", got)
	}
	// A joined record matches a period that holds its last sign-in.
	f.h.Note(rec(events.BindOK, "carol", "wiki", "192.0.2.20", t0.Add(10*time.Minute)))
	f.h.Note(rec(events.BindOK, "carol", "wiki", "192.0.2.20", t0.Add(50*time.Minute)))
	f.flush(t)
	if got := f.find(t, Query{Accounts: []string{"carol"}, Since: t0.Add(40 * time.Minute)}); len(got) != 1 {
		t.Errorf("a joined record by its last sign-in: %v", got)
	}
}

// TestHistory_Match_Buffer: the same selection applies to the records of
// the buffer of events, which keep their sequence numbers.
func TestHistory_Match_Buffer(t *testing.T) {
	t.Parallel()
	q := Query{Accounts: []string{"alice"}, Result: ResultOK}
	if r := rec(events.BindOK, "alice", "wiki", "192.0.2.10", t0); !q.Match(&r) {
		t.Error("a sign-in of the buffer does not match")
	}
	if r := rec(events.Lockdown, "alice", "", "", t0); q.Match(&r) {
		t.Error("an event outside the history matches")
	}
	if r := rec(events.BindOK, "alice", "wiki", "not-an-address", t0); (&Query{Address: netip.MustParsePrefix("192.0.2.0/24")}).Match(&r) {
		t.Error("a record without an address matches an address")
	}
	if r := rec(events.BindOK, "alice", "wiki", "::ffff:192.0.2.10", t0); !(&Query{Address: netip.MustParsePrefix("192.0.2.10/32")}).Match(&r) {
		t.Error("an IPv4 address written as IPv6 does not match")
	}
}

// TestHistory_Days: with 0 days nothing is kept; Prune deletes the
// records older than the term and, with 0, every record.
func TestHistory_Days(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.days.Store(0)
	f.h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0))
	f.flush(t)
	if got := f.find(t, Query{}); len(got) != 0 || f.h.Kept() {
		t.Fatalf("kept with 0 days: %v", got)
	}
	f.days.Store(30)
	if !f.h.Kept() {
		t.Fatal("not kept with 30 days")
	}
	for _, d := range []int{40, 31, 29, 1} {
		f.h.Note(rec(events.BindFail, fmt.Sprint("u", d), "wiki", "192.0.2.10", t0.AddDate(0, 0, -d)))
	}
	f.flush(t)
	if n, err := f.h.Prune(t0, 30); err != nil || n != 2 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if got := f.find(t, Query{}); !slices.Equal(got, []string{"bind_fail u29 wiki 192.0.2.10", "bind_fail u1 wiki 192.0.2.10"}) {
		t.Fatalf("kept %v", got)
	}
	f.h.Note(rec(events.BindFail, "u0", "wiki", "192.0.2.10", t0))
	if n, err := f.h.Prune(t0, 0); err != nil || n != 2 {
		t.Fatalf("pruned all: %d, %v", n, err)
	}
	f.flush(t)
	if got := f.find(t, Query{}); len(got) != 0 {
		t.Fatalf("left after 0 days: %v", got)
	}
	// A record noted before the term went to 0 is not written.
	f.days.Store(30)
	f.h.Note(rec(events.BindFail, "u2", "wiki", "192.0.2.10", t0))
	f.days.Store(0)
	f.flush(t)
	f.days.Store(30)
	if got := f.find(t, Query{}); len(got) != 0 {
		t.Fatalf("written after 0 days: %v", got)
	}
}

// TestHistory_Forget: the names of an anonymised account leave its
// records, in the store and waiting for it; the rest stays.
func TestHistory_Forget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0))
	f.h.Note(rec(events.BindOK, "CN=Alice,DC=example,DC=org", "wiki", "192.0.2.10", t0.Add(time.Minute)))
	f.h.Note(rec(events.BindFail, "bob", "wiki", "192.0.2.10", t0.Add(2*time.Minute)))
	f.flush(t)
	f.h.Note(rec(events.Lock, "alice", "wiki", "", t0.Add(3*time.Minute)))
	n, err := f.h.Forget(Query{Accounts: []string{"alice", "cn=alice,dc=example,dc=org"}})
	if err != nil || n != 3 {
		t.Fatalf("forgot %d, %v", n, err)
	}
	f.flush(t)
	want := []string{"bind_fail  wiki 192.0.2.10", "bind_ok  wiki 192.0.2.10 x1", "bind_fail bob wiki 192.0.2.10", "lock  wiki "}
	if got := f.find(t, Query{}); !slices.Equal(got, want) {
		t.Fatalf("after forgetting: %v, want %v", got, want)
	}
	if n, err := f.h.Forget(Query{}); err != nil || n != 0 {
		t.Fatalf("forget nobody: %d, %v", n, err)
	}
}

// TestHistory_LockedStore: records wait for a locked store up to the
// bound, and the ones above it are counted as lost.
func TestHistory_LockedStore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	h := New(f.st, Options{Days: func() int { return 90 }, MaxPending: 2})
	if h.Kept() {
		t.Error("kept in a locked store")
	}
	for i := range 3 {
		h.Note(rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0.Add(time.Duration(i)*time.Second)))
	}
	if err := h.Flush(); !errors.Is(err, store.ErrLocked) {
		t.Errorf("flush into a locked store: %v", err)
	}
	if h.Dropped() != 1 {
		t.Errorf("dropped %d", h.Dropped())
	}
	if _, err := h.Find(Query{}); !errors.Is(err, store.ErrLocked) {
		t.Errorf("find in a locked store: %v", err)
	}
}

// TestHistory_Run: the records of a subscription reach the store, the
// last ones when the context ends.
func TestHistory_Run(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.h = New(f.st, Options{Days: func() int { return 90 }, FlushEvery: time.Hour})
	ch := make(chan events.Record, 4)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.h.Run(ctx, ch)
	}()
	ch <- rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0)
	ch <- rec(events.BindFail, "bob", "wiki", "192.0.2.10", t0.Add(time.Second))
	for len(ch) > 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	wg.Wait()
	f.open(t)
	if got := f.find(t, Query{}); len(got) != 2 || strings.Contains(strings.Join(got, ","), "seq") {
		t.Fatalf("after Run: %v", got)
	}
}

// TestResultOf_Kinds: every kind of the history has a result, and no
// other kind has one.
func TestResultOf_Kinds(t *testing.T) {
	t.Parallel()
	for _, k := range Kinds {
		if !slices.Contains(Results, ResultOf(k)) {
			t.Errorf("%s: %q", k, ResultOf(k))
		}
	}
	if ResultOf(events.Lockdown) != "" {
		t.Error("a kind outside the history has a result")
	}
}

// TestRecent_Buffer: the buffer answers the newest matching sign-ins,
// oldest first; without a bus the answer is empty, not nil.
func TestRecent_Buffer(t *testing.T) {
	t.Parallel()
	if got := Recent(nil, &Query{Limit: 5}); got == nil || len(got) != 0 {
		t.Fatalf("without a bus: %#v", got)
	}
	bus := events.NewBus(events.Options{Host: "h", BufferSize: 100})
	for i, ev := range []events.Event{
		{Event: events.BindOK, Account: "alice", ClientIP: "192.0.2.10"},
		{Event: events.Lockdown},
		{Event: events.BindFail, Account: "alice", ClientIP: "192.0.2.11", Reason: "invalid_password"},
		{Event: events.BindOK, Account: "bob", ClientIP: "192.0.2.12"},
		{Event: events.BindOK, Account: "alice", ClientIP: "192.0.2.13"},
	} {
		ev.Profile = fmt.Sprintf("app%d", i)
		bus.Emit(ev)
	}
	ips := func(recs []events.Record) string {
		s := make([]string, 0, len(recs))
		for _, r := range recs {
			s = append(s, r.ClientIP)
		}
		return strings.Join(s, " ")
	}
	for _, tc := range []struct {
		name string
		q    Query
		want string
	}{
		{"all", Query{}, "192.0.2.10 192.0.2.11 192.0.2.12 192.0.2.13"},
		{"newest two", Query{Limit: 2}, "192.0.2.12 192.0.2.13"},
		{"person", Query{Accounts: []string{"alice"}, Limit: 10}, "192.0.2.10 192.0.2.11 192.0.2.13"},
		{"failures", Query{Result: ResultFail, Limit: 10}, "192.0.2.11"},
		{"none", Query{Accounts: []string{"carol"}, Limit: 10}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ips(Recent(bus, &tc.q)); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
