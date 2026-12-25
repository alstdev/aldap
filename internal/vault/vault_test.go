package vault

import (
	"crypto/rand"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/store"
)

// fastParams are argon2id costs for tests that are not about the costs:
// set past the validation, they keep hundreds of hashes cheap.
var fastParams = Params{Memory: 32, Time: 1, Threads: 1}

// sink collects events.
type sink struct {
	mu sync.Mutex
	ev []events.Event
}

func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = append(s.ev, e)
}

// take returns the events since the last call.
func (s *sink) take() []events.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.ev
	s.ev = nil
	return out
}

// kinds lists the kinds of the events since the last call.
func (s *sink) kinds(t *testing.T) []string {
	t.Helper()
	evs := s.take()
	schematest.CheckEvents(t, evs...)
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.Event
	}
	return out
}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fixture struct {
	v   *Vault
	st  *store.Store
	ev  *sink
	clk *clock
	// halves reopen the store.
	dir            string
	half1, half2   []byte
	defaultsConfig Config
}

func testConfig() Config {
	return Config{Hash: Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}, MaxParallel: 4, Policy: DefaultPolicy(),
		LinkTTL: 30 * time.Minute, LinkMaxAttempts: 5, Applies: AllApply()}
}

func newStore(t *testing.T) (*store.Store, string, []byte, []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := make([]byte, store.HalfBytes), make([]byte, store.HalfBytes)
	if _, err := rand.Read(h1); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(h2); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(dir, h1, h2); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dir, h1, h2
}

// newFixture returns a vault over a fresh, open store with fast hashes.
// everyKind asks for a character of every kind.
func everyKind(c *Config) {
	c.Policy.RequireUpper, c.Policy.RequireLower, c.Policy.RequireDigit, c.Policy.RequireSymbol = true, true, true, true
}

func newFixture(t *testing.T, mods ...func(*Config)) *fixture {
	t.Helper()
	st, dir, h1, h2 := newStore(t)
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	f := &fixture{st: st, ev: &sink{}, clk: &clock{t: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)}, dir: dir, half1: h1, half2: h2}
	f.defaultsConfig = testConfig()
	for _, m := range mods {
		m(&f.defaultsConfig)
	}
	f.v = f.open(t, st)
	return f
}

// open builds a vault over st the way the daemon does, then makes its
// hashes cheap.
func (f *fixture) open(t *testing.T, st Store) *Vault {
	t.Helper()
	v, err := New(Options{Store: st, Events: f.ev, Logger: slog.New(slog.DiscardHandler), Now: f.clk.now}, f.defaultsConfig)
	if err != nil {
		t.Fatal(err)
	}
	v.h.p = fastParams
	return v
}

var (
	alice = Account{Key: "0000000000000000000000000000000a", Name: "alice.adams", Names: []string{"alice.adams", "alice.adams@example.org"}}
	bob   = Account{Key: "0000000000000000000000000000000b", Name: "bob.brown", Names: []string{"bob.brown", "bob.brown@example.org"}}
)

// Passwords that meet the default policy.
const (
	goodPW  = "Correct-horse-battery-1"
	goodPW2 = "Another-staple-battery-2"
)

func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*Config)
		ok   bool
	}{
		{"defaults", func(*Config) {}, true},
		{"memory below the floor", func(c *Config) { c.Hash.Memory = MinMemoryKiB - 1 }, false},
		{"memory above the ceiling", func(c *Config) { c.Hash.Memory = MaxMemoryKiB + 1 }, false},
		{"time below the floor", func(c *Config) { c.Hash.Time = 1 }, false},
		{"time above the ceiling", func(c *Config) { c.Hash.Time = MaxTime + 1 }, false},
		{"no threads", func(c *Config) { c.Hash.Threads = 0 }, false},
		{"too many threads", func(c *Config) { c.Hash.Threads = MaxThreads + 1 }, false},
		{"no slot", func(c *Config) { c.MaxParallel = 0 }, false},
		{"too many slots", func(c *Config) { c.MaxParallel = MaxParallel + 1 }, false},
		{"short min_length", func(c *Config) { c.Policy.MinLength = 7 }, false},
		{"min_length 8", func(c *Config) { c.Policy.MinLength = 8 }, true},
		{"long min_length", func(c *Config) { c.Policy.MinLength = 129; c.Policy.MaxLength = 200 }, false},
		{"max below min", func(c *Config) { c.Policy.MaxLength = c.Policy.MinLength - 1 }, false},
		{"huge max_length", func(c *Config) { c.Policy.MaxLength = MaxPasswordLength + 1 }, false},
		{"negative history", func(c *Config) { c.Policy.History = -1 }, false},
		{"long history", func(c *Config) { c.Policy.History = MaxHistory + 1 }, false},
		{"short link ttl", func(c *Config) { c.LinkTTL = MinLinkTTL - time.Second }, false},
		{"long link ttl", func(c *Config) { c.LinkTTL = MaxLinkTTL + time.Second }, false},
		{"no attempts", func(c *Config) { c.LinkMaxAttempts = 0 }, false},
		{"too many attempts", func(c *Config) { c.LinkMaxAttempts = MaxLinkMaxAttempts + 1 }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			tc.mod(&c)
			if err := c.Validate(); (err == nil) != tc.ok {
				t.Fatalf("Validate = %v, want ok=%v", err, tc.ok)
			}
			if _, err := New(Options{}, c); (err == nil) != tc.ok {
				t.Fatalf("New = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestConfigure(t *testing.T) {
	f := newFixture(t)
	c := testConfig()
	c.MaxParallel, c.LinkTTL, c.Policy.MinLength = 2, time.Hour, 20
	if err := f.v.Configure(c); err != nil {
		t.Fatal(err)
	}
	if cap(f.v.h.sem) != 2 || f.v.config().LinkTTL != time.Hour {
		t.Fatalf("configuration not applied: %d slots, ttl %s", cap(f.v.h.sem), f.v.config().LinkTTL)
	}
	if p, err := f.v.Policy(); err != nil || p.MinLength != 20 {
		t.Fatalf("policy: %+v %v", p, err)
	}
	c.Hash.Time = 0
	if err := f.v.Configure(c); err == nil {
		t.Fatal("bad costs accepted")
	}
	if f.v.config().Hash.Time == 0 {
		t.Fatal("a refused configuration was applied")
	}
}
