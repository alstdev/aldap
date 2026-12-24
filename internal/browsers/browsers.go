// Package browsers keeps the trusted browsers of people (SPEC §39.1): the
// public half of a key the page created in the browser, the kind of the
// browser and of its system, when it was added and on which days its
// person signed in with the password and the 2FA code. The keys are not
// secret, but they and the days say who uses which browser: they never
// reach the events or the logs.
package browsers

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Places a browser is trusted at. The user page and the console have other
// addresses, so a browser has a key and a record of its own at each.
const (
	PlacePortal  = "portal"
	PlaceConsole = "console"
)

// Places lists the places in the order documents show them.
var Places = []string{PlacePortal, PlaceConsole}

// Modes of a place ([trusted_browsers] portal, console).
const (
	ModeOff   = "off"
	ModeLearn = "learn"
)

// DaysKept is how far back the days of sign-ins are kept.
const DaysKept = 30

// dayLayout writes a day of a sign-in, in the local time of the core.
const dayLayout = time.DateOnly

// Settings are [trusted_browsers].
type Settings struct {
	// Portal and Console are the modes of the places.
	Portal, Console string
	// Max bounds the browsers of an account at each place.
	Max int
	// Idle is how long a browser without sign-ins is kept.
	Idle time.Duration
}

// Learns reports whether the place records browsers.
func (s Settings) Learns(place string) bool {
	switch place {
	case PlacePortal:
		return s.Portal == ModeLearn
	case PlaceConsole:
		return s.Console == ModeLearn
	}
	return false
}

// IdleDays is Idle in whole days, as documents name it.
func (s Settings) IdleDays() int { return int(s.Idle / (24 * time.Hour)) }

// Account names the person of a browser.
type Account struct {
	// Key is the account key; Name goes into the events.
	Key, Name string
}

// Seen is the browser of a sign-in.
type Seen struct {
	// ID is the thumbprint of the key and Key its public half, an
	// uncompressed P-256 point.
	ID  string
	Key []byte
	// Agent is the User-Agent of the browser; only its kind and system
	// are kept.
	Agent string
}

// Browser is a browser of an account at one place.
type Browser struct {
	ID     string    `json:"id"`
	Key    []byte    `json:"key"`
	Kind   string    `json:"kind"`
	System string    `json:"system"`
	Added  time.Time `json:"added"`
	Used   time.Time `json:"used"`
	// Days are the days of sign-ins with the password and the 2FA code
	// within DaysKept, ascending.
	Days []string `json:"days"`
}

// DayTimes returns Days as times, the start of each day.
func (b *Browser) DayTimes() []time.Time {
	out := make([]time.Time, 0, len(b.Days))
	for _, d := range b.Days {
		if t, err := time.ParseInLocation(dayLayout, d, time.Local); err == nil {
			out = append(out, t)
		}
	}
	return out
}

// record holds the browsers of one account by place.
type record struct {
	Name     string               `json:"name"`
	Browsers map[string][]Browser `json:"browsers"`
}

func (r *record) empty() bool {
	for _, list := range r.Browsers {
		if len(list) > 0 {
			return false
		}
	}
	return true
}

// Store is what the package needs of the store.
type Store interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Service keeps the browsers. It is safe for concurrent use.
type Service struct {
	st  Store
	ev  events.Sink
	now func() time.Time
	set atomic.Pointer[Settings]
	// mu orders the changes of the records.
	mu sync.Mutex
}

// New returns a service that records nothing until Configure.
func New(st Store, ev events.Sink, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	s := &Service{st: st, ev: ev, now: now}
	s.set.Store(&Settings{Portal: ModeOff, Console: ModeOff})
	return s
}

// Configure follows the settings in force.
func (s *Service) Configure(set Settings) { s.set.Store(&set) }

// Settings returns the settings in force.
func (s *Service) Settings() Settings { return *s.set.Load() }

func (s *Service) load(key string) (*record, error) {
	raw, err := s.st.Get(store.BucketBrowsers, key)
	if errors.Is(err, store.ErrNotFound) {
		return &record{Browsers: map[string][]Browser{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("trusted browsers: %w", err)
	}
	return decode(raw)
}

func decode(raw []byte) (*record, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("trusted browsers: %w", store.ErrCorrupted)
	}
	if r.Browsers == nil {
		r.Browsers = map[string][]Browser{}
	}
	return &r, nil
}

func (s *Service) save(key string, r *record) error {
	if r.empty() {
		if err := s.st.Delete(store.BucketBrowsers, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("trusted browsers: %w", err)
		}
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := s.st.Put(store.BucketBrowsers, key, raw); err != nil {
		return fmt.Errorf("trusted browsers: %w", err)
	}
	return nil
}

// Learn records a sign-in with the password and the 2FA code from a
// browser in the mode «learn» and returns until when the browser is kept.
// It returns the zero time when nothing was recorded: the place does not
// learn, or the account has as many browsers there as it may (SPEC §39.2).
// The sign-in goes on either way.
func (s *Service) Learn(place string, acct Account, b Seen) (time.Time, error) {
	set := s.Settings()
	if !set.Learns(place) || acct.Key == "" || b.ID == "" || len(b.Key) == 0 {
		return time.Time{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	r, err := s.load(acct.Key)
	if err != nil {
		return time.Time{}, err
	}
	r.Name = acct.Name
	gone := r.prune(now, set.Idle)
	list := r.Browsers[place]
	i := slices.IndexFunc(list, func(x Browser) bool { return x.ID == b.ID })
	added := i < 0
	if added && len(list) < set.Max {
		kind, system := ParseAgent(b.Agent)
		list = append(list, Browser{ID: b.ID, Key: slices.Clone(b.Key), Kind: kind, System: system, Added: stamp(now)})
		i = len(list) - 1
	}
	if i < 0 && len(gone) == 0 {
		return time.Time{}, nil // no room, nothing changed
	}
	var until time.Time
	if i >= 0 {
		list[i].signedIn(now)
		until = list[i].Used.Add(set.Idle)
	}
	r.Browsers[place] = list
	if err := s.save(acct.Key, r); err != nil {
		return time.Time{}, err
	}
	s.reportIdle(acct.Name, gone)
	if added && i >= 0 {
		s.ev.Emit(events.Event{Event: events.BrowserLearned, Level: events.LevelLow, Account: acct.Name, Data: map[string]any{"place": place}})
	}
	return until, nil
}

func stamp(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

// signedIn adds the day of a sign-in; days older than DaysKept go.
func (b *Browser) signedIn(now time.Time) {
	b.Used = stamp(now)
	today, first := now.Format(dayLayout), now.AddDate(0, 0, -DaysKept).Format(dayLayout)
	b.Days = slices.DeleteFunc(b.Days, func(d string) bool { return d < first || d == today })
	b.Days = append(b.Days, today)
}

// prune removes the browsers without a sign-in for idle and returns their
// places, one per browser.
func (r *record) prune(now time.Time, idle time.Duration) []string {
	var gone []string
	if idle <= 0 {
		return nil
	}
	for _, place := range Places {
		list := r.Browsers[place]
		kept := slices.DeleteFunc(slices.Clone(list), func(b Browser) bool { return now.Sub(b.Used) >= idle })
		for range len(list) - len(kept) {
			gone = append(gone, place)
		}
		r.Browsers[place] = kept
	}
	return gone
}

func (s *Service) reportIdle(name string, places []string) {
	for _, place := range places {
		s.ev.Emit(events.Event{Event: events.BrowserRemoved, Level: events.LevelLow, Account: name, Reason: ReasonIdle, Data: map[string]any{"place": place}})
	}
}

// ReasonIdle is the reason of browser_removed for a browser without
// sign-ins for [trusted_browsers] idle.
const ReasonIdle = "idle"

// List returns the browsers of an account by place.
func (s *Service) List(key string) (map[string][]Browser, error) {
	r, err := s.load(key)
	if err != nil {
		return nil, err
	}
	return r.Browsers, nil
}

// Knows reports whether the browser id of the account signed in at place
// within [trusted_browsers] idle; false when the store cannot be read.
func (s *Service) Knows(place, account, id string) bool {
	if account == "" || id == "" {
		return false
	}
	r, err := s.load(account)
	if err != nil {
		return false
	}
	now, idle := s.now(), s.Settings().Idle
	return slices.ContainsFunc(r.Browsers[place], func(b Browser) bool { return b.ID == id && now.Sub(b.Used) < idle })
}

// Prune removes the browsers of every account without a sign-in for
// [trusted_browsers] idle and returns their count. It runs in every mode:
// what the mode «learn» recorded is not kept longer once it is off.
func (s *Service) Prune() (int, error) {
	idle := s.Settings().Idle
	if idle <= 0 {
		return 0, nil // not configured yet
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	type change struct {
		r    *record
		gone []string
	}
	changes := map[string]change{}
	err := s.st.ForEach(store.BucketBrowsers, func(key string, raw []byte) error {
		r, err := decode(raw)
		if err != nil {
			return err
		}
		if gone := r.prune(now, idle); len(gone) > 0 {
			changes[key] = change{r: r, gone: gone}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("trusted browsers: %w", err)
	}
	n := 0
	for key, c := range changes {
		if err := s.save(key, c.r); err != nil {
			return n, err
		}
		n += len(c.gone)
		s.reportIdle(c.r.Name, c.gone)
	}
	return n, nil
}

// Forget deletes the browsers of an account: its data are deleted (SPEC
// §27.5). It reports whether there were any.
func (s *Service) Forget(key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.st.Delete(store.BucketBrowsers, key)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	}
	return false, fmt.Errorf("trusted browsers: %w", err)
}
