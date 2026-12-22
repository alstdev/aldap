package pairing

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

var olena = Account{Key: "k-olena", Name: "o.koval"}

// memStore keeps the records in memory; err refuses every call.
type memStore struct {
	m   map[string][]byte
	err error
}

func (s *memStore) Get(_, key string) ([]byte, error) {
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
	if s.err == nil {
		s.m[key] = value
	}
	return s.err
}

func (s *memStore) Delete(_, key string) error {
	if s.err != nil {
		return s.err
	}
	if _, ok := s.m[key]; !ok {
		return store.ErrNotFound
	}
	delete(s.m, key)
	return nil
}

func (s *memStore) ForEach(_ string, fn func(key string, value []byte) error) error {
	if s.err != nil {
		return s.err
	}
	for _, k := range slices.Sorted(maps.Keys(s.m)) {
		if err := fn(k, s.m[k]); err != nil {
			return err
		}
	}
	return nil
}

type sink struct {
	mu sync.Mutex
	ev []string
}

// Emit notes an event as «kind account system reason».
func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	system, _ := e.Data["system"].(string)
	reason, _ := e.Data["reason"].(string)
	s.ev = append(s.ev, strings.TrimSpace(strings.Join([]string{e.Event, e.Account, system, reason}, " ")))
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
	f := &fixture{t: t, st: &memStore{m: map[string][]byte{}}, ev: &sink{}, now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f.s = New(f.st, Options{Events: f.ev, Now: func() time.Time { return f.now }})
	return f
}

func (f *fixture) issue(a Account, system string) string {
	f.t.Helper()
	c, until, err := f.s.Issue(a, system)
	if err != nil || !until.Equal(f.now.Add(CodeTerm)) || len(c) != CodeLen {
		f.t.Fatalf("code %q until %s: %v", c, until, err)
	}
	return c
}

func allow(Account, time.Time) error { return nil }

// enrolled is when the 2FA of the account was connected.
var enrolled = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)

func (f *fixture) systems(key string, connected time.Time) string {
	f.t.Helper()
	list, err := f.s.List(key, connected)
	if err != nil {
		f.t.Fatal(err)
	}
	names := make([]string, 0, len(list))
	for _, c := range list {
		names = append(names, c.System)
	}
	return strings.Join(names, " ")
}

// TestRedeem is TESTING 365: a code works once, for its term and for the
// system it was made for; every refusal looks the same.
func TestRedeem(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := f.issue(olena, "messenger")
	second := f.issue(olena, "messenger")
	refused := func(name, system, typed string) {
		t.Helper()
		if a, err := f.s.Redeem(system, typed, allow); !errors.Is(err, ErrCode) || a != (Account{}) || err.Error() != ErrCode.Error() {
			t.Errorf("%s: %+v, %v", name, a, err)
		}
	}
	refused("a replaced code", "messenger", first)
	refused("a code of another system", "desk", second)
	refused("no code", "messenger", "")
	refused("half a code", "messenger", second[:4])
	if a, err := f.s.Redeem("messenger", " "+strings.ToLower(Format(second))+" ", allow); err != nil || a != olena {
		t.Fatalf("the code: %+v, %v", a, err)
	}
	refused("a used code", "messenger", second)
	late := f.issue(olena, "desk")
	f.now = f.now.Add(CodeTerm)
	refused("a late code", "desk", late)
	if got := f.systems(olena.Key, enrolled); got != "messenger" {
		t.Errorf("connected %q", got)
	}
	if want := []string{"system_connected o.koval messenger"}; !slices.Equal(f.ev.ev, want) {
		t.Errorf("events %q", f.ev.ev)
	}
}

// TestRedeem_May: a connection the core refuses spends the code, and
// nothing is connected.
func TestRedeem_May(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	c, blocked := f.issue(olena, "messenger"), errors.New("blocked")
	_, err := f.s.Redeem("messenger", c, func(a Account, made time.Time) error {
		if a != olena || !made.Equal(f.now) {
			t.Errorf("asked about %+v, %s", a, made)
		}
		return blocked
	})
	if !errors.Is(err, blocked) {
		t.Fatalf("refused: %v", err)
	}
	if _, err := f.s.Redeem("messenger", c, allow); !errors.Is(err, ErrCode) {
		t.Errorf("the code after the refusal: %v", err)
	}
	if got := f.systems(olena.Key, enrolled); got != "" {
		t.Errorf("connected %q", got)
	}
}

func (f *fixture) connect(a Account, systems ...string) {
	f.t.Helper()
	for _, s := range systems {
		if _, err := f.s.Redeem(s, f.issue(a, s), allow); err != nil {
			f.t.Fatal(err)
		}
	}
	f.ev.ev = nil
}

// TestDisconnect: the person ends a connection, and a code made before
// stops working with it.
func TestDisconnect(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.connect(olena, "messenger", "desk")
	if got := f.systems(olena.Key, enrolled); got != "desk messenger" {
		t.Fatalf("connected %q", got)
	}
	c := f.issue(olena, "messenger")
	if err := f.s.Disconnect(olena.Key, "messenger"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Redeem("messenger", c, allow); !errors.Is(err, ErrCode) {
		t.Errorf("a code from before: %v", err)
	}
	for _, key := range []string{olena.Key, "k-another"} {
		if err := f.s.Disconnect(key, "messenger"); !errors.Is(err, ErrNotConnected) {
			t.Errorf("%s: %v", key, err)
		}
	}
	if ok, err := f.s.Connected(olena.Key, "messenger", enrolled); err != nil || ok {
		t.Errorf("still connected: %v, %v", ok, err)
	}
	if ok, err := f.s.Connected(olena.Key, "desk", enrolled); err != nil || !ok {
		t.Errorf("the other system: %v, %v", ok, err)
	}
	if want := []string{"system_disconnected o.koval messenger person"}; !slices.Equal(f.ev.ev, want) {
		t.Errorf("events %q", f.ev.ev)
	}
}

// TestList_AnotherTOTP: a connection made with another 2FA than the one in
// force, or with none in force, ends.
func TestList_AnotherTOTP(t *testing.T) {
	t.Parallel()
	for name, connected := range map[string]time.Time{"another": time.Date(2026, 12, 1, 9, 0, 1, 0, time.UTC), "none": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.connect(olena, "messenger")
			if got := f.systems(olena.Key, f.now); got != "messenger" {
				t.Fatalf("connected within the second of the 2FA: %q", got)
			}
			if got := f.systems(olena.Key, connected); got != "" {
				t.Fatalf("connected %q", got)
			}
			if got := f.systems(olena.Key, enrolled); got != "" || len(f.st.m) != 0 {
				t.Errorf("the connection is back: %q", got)
			}
			if want := []string{"system_disconnected o.koval messenger totp"}; !slices.Equal(f.ev.ev, want) {
				t.Errorf("events %q", f.ev.ev)
			}
		})
	}
}

// TestKeep: a system that left the configuration loses its connections and
// codes, so one called like it later starts without them.
func TestKeep(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	taras := Account{Key: "k-taras", Name: "t.bondar"}
	f.connect(olena, "messenger", "desk")
	f.connect(taras, "messenger")
	c := f.issue(taras, "messenger")
	if err := f.s.Keep([]string{"desk"}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Keep([]string{"desk", "messenger"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Redeem("messenger", c, allow); !errors.Is(err, ErrCode) {
		t.Errorf("the code: %v", err)
	}
	if a, b := f.systems(olena.Key, enrolled), f.systems(taras.Key, enrolled); a != "desk" || b != "" {
		t.Errorf("connected %q and %q", a, b)
	}
	if want := []string{"system_disconnected o.koval messenger removed", "system_disconnected t.bondar messenger removed"}; !slices.Equal(f.ev.ev, want) {
		t.Errorf("events %q", f.ev.ev)
	}
}

// TestForget: the data of a deleted account are gone, its codes too.
func TestForget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.connect(olena, "messenger")
	c := f.issue(olena, "desk")
	if err := errors.Join(f.s.Forget(olena.Key), f.s.Forget(olena.Key)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Redeem("desk", c, allow); !errors.Is(err, ErrCode) || len(f.st.m) != 0 {
		t.Errorf("after forgetting: %v, %v", err, f.st.m)
	}
}

// TestStoreFails: an unreadable store connects nothing and tells so.
func TestStoreFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.connect(olena, "messenger")
	c := f.issue(olena, "desk")
	f.st.err = store.ErrLocked
	_, errRedeem := f.s.Redeem("desk", c, allow)
	ok, errConnected := f.s.Connected(olena.Key, "messenger", enrolled)
	for name, err := range map[string]error{"redeem": errRedeem, "connected": errConnected, "disconnect": f.s.Disconnect(olena.Key, "messenger"),
		"keep": f.s.Keep(nil), "forget": f.s.Forget(olena.Key)} {
		if !errors.Is(err, store.ErrLocked) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.st.err, f.st.m[olena.Key] = nil, []byte("{")
	if _, err := f.s.List(olena.Key, enrolled); !errors.Is(err, store.ErrCorrupted) || ok {
		t.Errorf("a broken record: %v, %v", err, ok)
	}
}
