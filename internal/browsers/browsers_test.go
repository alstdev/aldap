package browsers

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
	"aldap/internal/useragent"
)

const (
	idle   = 90 * 24 * time.Hour
	chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)

var olena = Account{Key: "k-olena", Name: "o.koval"}

// memStore keeps the records in memory; err refuses every call.
type memStore struct {
	mu  sync.Mutex
	m   map[string][]byte
	err error
}

func (s *memStore) Get(_, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	v, ok := s.m[key]
	if !ok {
		return nil, store.ErrNotFound
	}
	return v, nil
}

func (s *memStore) Put(_, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.m[key] = value
	}
	return s.err
}

func (s *memStore) Delete(_, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if _, ok := s.m[key]; !ok {
		return store.ErrNotFound
	}
	delete(s.m, key)
	return nil
}

func (s *memStore) ForEach(_ string, fn func(string, []byte) error) error {
	s.mu.Lock()
	m := maps.Clone(s.m)
	err := s.err
	s.mu.Unlock()
	if err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if err := fn(k, m[k]); err != nil {
			return err
		}
	}
	return nil
}

type sink struct {
	mu sync.Mutex
	ev []events.Event
}

func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = append(s.ev, e)
}

// names lists the events as «kind reason place account».
func (s *sink) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.ev))
	for _, e := range s.ev {
		place, _ := e.Data["place"].(string)
		out = append(out, strings.Join([]string{e.Event, e.Reason, place, e.Account}, " "))
	}
	return out
}

type fixture struct {
	t   *testing.T
	s   *Service
	st  *memStore
	ev  *sink
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, st: &memStore{m: map[string][]byte{}}, ev: &sink{}, now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.Local)}
	f.s = New(f.st, f.ev, func() time.Time { return f.now })
	f.s.Configure(Settings{Portal: ModeLearn, Console: ModeLearn, Max: 5, Idle: idle})
	return f
}

func seen(id string) Seen {
	return Seen{ID: id, Key: []byte("point-" + id), Agent: useragent.Parse(chrome)}
}

func (f *fixture) learn(place, id string) time.Time {
	f.t.Helper()
	until, err := f.s.Learn(place, olena, seen(id))
	if err != nil {
		f.t.Fatal(err)
	}
	return until
}

func (f *fixture) list(place string) []Browser {
	f.t.Helper()
	m, err := f.s.List(olena.Key)
	if err != nil {
		f.t.Fatal(err)
	}
	return m[place]
}

// TESTING 360: a sign-in records the browser once and the day of every
// sign-in; the days of the last 30 stay.
func TestLearn_Days(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if until := f.learn(PlacePortal, "a"); !until.Equal(f.now.Add(idle)) {
		t.Fatalf("kept until %v", until)
	}
	added := f.now
	f.now = f.now.Add(3 * time.Hour)
	f.learn(PlacePortal, "a")
	f.now = f.now.AddDate(0, 0, 4)
	f.learn(PlacePortal, "a")
	f.learn(PlaceConsole, "b")
	got := f.list(PlacePortal)
	if len(got) != 1 || got[0].Kind != useragent.Chrome || got[0].System != useragent.Windows || string(got[0].Key) != "point-a" ||
		!got[0].Added.Equal(added) || !got[0].Used.Equal(f.now) || !slices.Equal(got[0].Days, []string{"2026-12-01", "2026-12-05"}) {
		t.Fatalf("browsers of the user page: %+v", got)
	}
	if days := got[0].DayTimes(); len(days) != 2 || !days[0].Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)) {
		t.Errorf("days: %v", days)
	}
	if c := f.list(PlaceConsole); len(c) != 1 || c[0].ID != "b" {
		t.Errorf("browsers of the admin panel: %+v", c)
	}
	f.now = f.now.AddDate(0, 0, DaysKept-3)
	f.learn(PlacePortal, "a")
	if got := f.list(PlacePortal)[0].Days; !slices.Equal(got, []string{"2026-12-05", "2027-01-01"}) {
		t.Errorf("days after 31 days: %v", got)
	}
	if got, want := f.ev.names(), []string{"browser_learned  portal o.koval", "browser_learned  console o.koval"}; !slices.Equal(got, want) {
		t.Errorf("events: %v", got)
	}
}

// Nothing is recorded where the mode is off, without a key or an account.
func TestLearn_Nothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, b := range []Seen{{}, {ID: "a"}, {Key: []byte("p")}} {
		if until, err := f.s.Learn(PlacePortal, olena, b); err != nil || !until.IsZero() {
			t.Errorf("%+v: %v, %v", b, until, err)
		}
	}
	if until, err := f.s.Learn(PlacePortal, Account{Name: "o.koval"}, seen("a")); err != nil || !until.IsZero() {
		t.Errorf("no account: %v, %v", until, err)
	}
	f.s.Configure(Settings{Portal: ModeOff, Console: ModeLearn, Max: 5, Idle: idle})
	if until := f.learn(PlacePortal, "a"); !until.IsZero() {
		t.Error("recorded in the mode off")
	}
	if until := f.learn("elsewhere", "a"); !until.IsZero() {
		t.Error("recorded at an unknown place")
	}
	if len(f.st.m) != 0 || len(f.ev.names()) != 0 {
		t.Errorf("records %v, events %v", f.st.m, f.ev.names())
	}
}

// TESTING 361: over the limit nothing is recorded until a browser is
// forgotten; the known ones go on.
func TestLearn_Limit(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.s.Configure(Settings{Portal: ModeLearn, Console: ModeLearn, Max: 2, Idle: idle})
	f.learn(PlacePortal, "a")
	f.now = f.now.AddDate(0, 0, 60)
	f.learn(PlacePortal, "b")
	if until := f.learn(PlacePortal, "c"); !until.IsZero() || len(f.list(PlacePortal)) != 2 {
		t.Fatalf("a third browser: until %v, %+v", until, f.list(PlacePortal))
	}
	if until := f.learn(PlacePortal, "b"); until.IsZero() {
		t.Error("a known browser is no longer recorded")
	}
	if until := f.learn(PlaceConsole, "c"); until.IsZero() {
		t.Error("the browsers of the user page count in the admin panel")
	}
	f.now = f.now.AddDate(0, 0, 30) // «a» is idle for 90 days
	if until := f.learn(PlacePortal, "c"); until.IsZero() {
		t.Error("no room after a browser was forgotten")
	}
	want := []string{"browser_learned  portal o.koval", "browser_learned  portal o.koval", "browser_learned  console o.koval",
		"browser_removed idle portal o.koval", "browser_learned  portal o.koval"}
	if got := f.ev.names(); !slices.Equal(got, want) {
		t.Errorf("events: %v", got)
	}
	// A lower limit keeps the browsers recorded before.
	f.s.Configure(Settings{Portal: ModeLearn, Max: 1, Idle: idle})
	if until := f.learn(PlacePortal, "b"); until.IsZero() || len(f.list(PlacePortal)) != 2 {
		t.Errorf("under a lower limit: %v, %+v", until, f.list(PlacePortal))
	}
}

// TESTING 361: a browser without a sign-in for idle is deleted, in the
// mode off too; the record of an account without browsers goes.
func TestPrune(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.learn(PlacePortal, "a")
	f.learn(PlaceConsole, "b")
	f.now = f.now.Add(idle - time.Second)
	if n, err := f.s.Prune(); err != nil || n != 0 {
		t.Fatalf("before the term: %d, %v", n, err)
	}
	f.learn(PlaceConsole, "b")
	f.now = f.now.Add(time.Second)
	f.s.Configure(Settings{Portal: ModeOff, Console: ModeOff, Max: 5, Idle: idle})
	if n, err := f.s.Prune(); err != nil || n != 1 {
		t.Fatalf("after the term: %d, %v", n, err)
	}
	if len(f.list(PlacePortal)) != 0 || len(f.list(PlaceConsole)) != 1 {
		t.Fatal("the wrong browser is forgotten")
	}
	f.now = f.now.Add(idle)
	if n, err := f.s.Prune(); err != nil || n != 1 || len(f.st.m) != 0 {
		t.Fatalf("the last browser: %d, %v, %d records", n, err, len(f.st.m))
	}
	got := f.ev.names()[2:]
	if want := []string{"browser_removed idle portal o.koval", "browser_removed idle console o.koval"}; !slices.Equal(got, want) {
		t.Errorf("events: %v", got)
	}
}

// Before the configuration is known nothing is deleted.
func TestPrune_NotConfigured(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.learn(PlacePortal, "a")
	s := New(f.st, f.ev, func() time.Time { return f.now.AddDate(10, 0, 0) })
	if n, err := s.Prune(); err != nil || n != 0 || len(f.st.m) != 1 {
		t.Fatalf("%d, %v", n, err)
	}
}

func TestForget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.learn(PlacePortal, "a")
	if ok, err := f.s.Forget(olena.Key); err != nil || !ok || len(f.st.m) != 0 {
		t.Fatalf("%v, %v", ok, err)
	}
	if ok, err := f.s.Forget(olena.Key); err != nil || ok {
		t.Fatalf("again: %v, %v", ok, err)
	}
}

// The store answers errors as they are; a damaged record is one too, and
// is never taken for an empty one.
func TestService_StoreErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.st.m[olena.Key] = []byte("{")
	if _, err := f.s.Learn(PlacePortal, olena, seen("a")); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("a damaged record: %v", err)
	}
	if _, err := f.s.Prune(); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("the pass over a damaged record: %v", err)
	}
	if string(f.st.m[olena.Key]) != "{" {
		t.Error("the damaged record is overwritten")
	}
	f.st.err = store.ErrLocked
	if _, err := f.s.Learn(PlacePortal, olena, seen("a")); !errors.Is(err, store.ErrLocked) {
		t.Errorf("Learn: %v", err)
	}
	if _, err := f.s.List(olena.Key); !errors.Is(err, store.ErrLocked) {
		t.Errorf("List: %v", err)
	}
	if _, err := f.s.Prune(); !errors.Is(err, store.ErrLocked) {
		t.Errorf("Prune: %v", err)
	}
	if _, err := f.s.Forget(olena.Key); !errors.Is(err, store.ErrLocked) {
		t.Errorf("Forget: %v", err)
	}
	if len(f.ev.names()) != 0 {
		t.Errorf("events: %v", f.ev.names())
	}
}

// TESTING 361: an event names the person and the place, never the browser
// or its key, and the record keeps codes, never the header.
func TestLearn_Private(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.learn(PlacePortal, "thumbprint-a")
	raw, err := json.Marshal(f.ev.ev)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"thumbprint", "point-", useragent.Chrome, useragent.Windows} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("the event holds %q: %s", bad, raw)
		}
	}
	if strings.Contains(string(f.st.m[olena.Key]), "Mozilla") {
		t.Error("the record holds the header")
	}
}

func TestSettings_IdleDays(t *testing.T) {
	t.Parallel()
	if n := (Settings{Idle: idle}).IdleDays(); n != 90 {
		t.Errorf("%d days", n)
	}
}

// TestKnows: a browser is known at the place and for the account it signed
// in for, until it is not used for the term; a store that cannot be read
// knows none.
func TestKnows(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.learn(PlacePortal, "a")
	for _, tc := range []struct {
		name, place, account, id string
		want                     bool
	}{
		{"the browser", PlacePortal, olena.Key, "a", true},
		{"another browser", PlacePortal, olena.Key, "b", false},
		{"another place", PlaceConsole, olena.Key, "a", false},
		{"another account", PlacePortal, "k-petro", "a", false},
		{"without a key", PlacePortal, olena.Key, "", false},
		{"without an account", PlacePortal, "", "a", false},
	} {
		if got := f.s.Knows(tc.place, tc.account, tc.id); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	start := f.now
	f.now = start.Add(idle - time.Minute)
	if !f.s.Knows(PlacePortal, olena.Key, "a") {
		t.Error("forgotten before the term")
	}
	f.now = start.Add(idle)
	if f.s.Knows(PlacePortal, olena.Key, "a") {
		t.Error("known after the term")
	}
	f.now, f.st.err = start, store.ErrLocked
	if f.s.Knows(PlacePortal, olena.Key, "a") {
		t.Error("known while the store cannot be read")
	}
}
