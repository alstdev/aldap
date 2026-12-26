package main

// This file: the addresses the technical logins (client_bind) signed in
// from (SPEC §43.7). A wrong password of a technical login does not close an
// address the login signed in from, when its password has at least
// minClientPassword characters: what comes from there are the binds of the
// application itself or the names people type into its sign-in form, and
// closing it would stop the application for everybody. The administrators
// get one alert for the address instead. The addresses are kept in the
// store, without one in memory.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
)

const (
	// techAddrKeep is how long an address stays known without a right
	// sign-in of the login from it.
	techAddrKeep = 90 * 24 * time.Hour
	// techAddrSave is how often the store takes a newer sign-in from an
	// address it has already.
	techAddrSave = 24 * time.Hour
	// maxTechAddrs bounds the known addresses of an application: a new one
	// takes the place of the one that signed in the longest ago.
	maxTechAddrs = 256
	// techAddrPrefix precedes the name of the application in the key of its
	// record among the settings of the store.
	techAddrPrefix = "techaddr/"
	// macLabelTech separates the values of the record from the other uses
	// of the key of the store.
	macLabelTech = "technical login"
)

// techLogin is the technical login of an application as the configuration
// sets it: a digest of the DN and the password that tells a changed one,
// and the limit of wrong passwords.
type techLogin struct {
	digest      [sha256.Size]byte
	maxFailures int
	window      time.Duration
}

// newTechLogin describes the login of a profile (nil: none); password is the
// resolved one, "" for a profile that keeps only its hash. The digest is
// held in memory only: the store gets an HMAC of it under its own key.
func newTechLogin(p *config.Profile, password string, r config.Ratelimit) *techLogin {
	if p.ClientBind.DN == "" {
		return nil
	}
	if p.ClientBind.PasswordHash.IsSet() {
		password = p.ClientBind.PasswordHash.Reveal()
	}
	h := sha256.New()
	for _, s := range []string{strings.ToLower(p.ClientBind.DN), password} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	t := &techLogin{maxFailures: max(r.Account.MaxFailures, 1), window: r.Account.Window.D()}
	h.Sum(t.digest[:0])
	return t
}

// login tells this login from another one (listener.Config.ClientLogin);
// zero without one.
func (t *techLogin) login() (digest [sha256.Size]byte) {
	if t != nil {
		digest = t.digest
	}
	return digest
}

// techAddrs keeps the known addresses of every application and the wrong
// passwords that came from them.
type techAddrs struct {
	// saving orders the writes to the store; it is taken before mu. mu is
	// never held during a write: the limits of every application ask known.
	saving sync.Mutex

	mu    sync.Mutex
	ev    events.Sink
	log   *slog.Logger
	now   func() time.Time
	st    *store.Store // nil without [store]
	apps  map[string]*techApp
	swept time.Time
}

// techApp is one application.
type techApp struct {
	login techLogin
	// long tells that the password has at least minClientPassword
	// characters: known at a right sign-in, which has the password.
	long bool
	// seen are the last right sign-ins per address, saved those the store
	// has.
	seen, saved map[string]time.Time
	// read tells that the record of the store was read, dirty that memory
	// has something the store does not.
	read, dirty bool
	fails       map[string]*techFails
}

// techFails are the wrong passwords from a known address with less than the
// window between two of them.
type techFails struct {
	since, last time.Time
	n           int
	// told are those the events have named, the last one at toldAt.
	told   int
	toldAt time.Time
}

// techRecord is the record of an application in the store.
type techRecord struct {
	// Login is the HMAC of the digest of the DN and the password: another
	// one empties the list.
	Login     []byte               `json:"login"`
	Long      bool                 `json:"long"`
	Addresses map[string]time.Time `json:"addresses"`
}

func newTechAddrs(ev events.Sink, log *slog.Logger) *techAddrs {
	return &techAddrs{ev: ev, log: log, now: time.Now, apps: map[string]*techApp{}}
}

// open names the store; the records are read once it is unlocked.
func (t *techAddrs) open(st *store.Store) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st = st
}

// commit takes the technical logins of the configuration in force. An
// application whose DN or password changed starts with an empty list.
func (t *techAddrs) commit(logins map[string]techLogin) {
	defer t.flush()
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.apps, func(name string, _ *techApp) bool { _, ok := logins[name]; return !ok })
	for name, l := range logins {
		if a := t.apps[name]; a != nil && a.login.digest == l.digest {
			a.login = l
			continue
		}
		t.apps[name] = &techApp{login: l, seen: map[string]time.Time{}, saved: map[string]time.Time{}, fails: map[string]*techFails{}}
	}
	t.load()
}

// unlocked reads the records of the store and writes what was learned while
// it was locked.
func (t *techAddrs) unlocked() {
	defer t.flush()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.load()
}

// usable reports whether the store takes and gives records; t.mu must be
// held.
func (t *techAddrs) usable() bool { return t.st != nil && !t.st.Locked() }

// load reads the records not read yet; t.mu must be held.
func (t *techAddrs) load() {
	if !t.usable() {
		return
	}
	for name, a := range t.apps {
		if a.read {
			continue
		}
		err := t.read(name, a)
		if errors.Is(err, store.ErrLocked) {
			return // read at the next unlock
		}
		if err != nil {
			t.log.Warn("the known addresses of a technical login are not read: they are learned again", "profile", name, "err", err)
		}
		a.read = true
	}
}

func (t *techAddrs) read(name string, a *techApp) error {
	raw, err := t.st.Get(store.BucketSettings, techAddrPrefix+name)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	a.dirty = true // replaced by what is known now, unless it proves right
	if err != nil {
		return err
	}
	var rec techRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("record of %s: %w", name, store.ErrCorrupted)
	}
	mac, err := t.mac(name, a)
	if err != nil {
		return err
	}
	if !hmac.Equal(mac, rec.Login) {
		return nil // the DN or the password is another one
	}
	a.dirty = len(a.seen) > 0
	a.long = a.long || rec.Long
	now := t.now()
	for ip, at := range rec.Addresses {
		if expiredAddr(at, now) {
			a.dirty = true
			continue
		}
		if at.After(now) {
			at = now.UTC() // written before the clock was put right
		}
		a.saved[ip] = at
		if at.After(a.seen[ip]) {
			a.seen[ip] = at
		}
	}
	a.bound()
	return nil
}

func (t *techAddrs) mac(name string, a *techApp) ([]byte, error) {
	return t.st.MAC(macLabelTech, []byte(name), a.login.digest[:])
}

// flush writes the records that changed. One the store does not take stays
// in memory and is tried again with the next change.
func (t *techAddrs) flush() {
	t.saving.Lock()
	defer t.saving.Unlock()
	for {
		name, a, raw, err := t.nextDirty()
		if a == nil {
			return
		}
		if err == nil {
			err = t.write(name, raw)
		}
		if err != nil {
			t.mu.Lock()
			a.dirty, a.saved = true, map[string]time.Time{}
			t.mu.Unlock()
			t.log.Warn("the known addresses of a technical login are not stored", "profile", name, "err", err)
			return
		}
	}
}

// nextDirty takes one application whose record has to be written (a nil:
// none); raw nil removes the record.
func (t *techAddrs) nextDirty() (name string, a *techApp, raw []byte, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.usable() {
		return "", nil, nil, nil
	}
	for name, a = range t.apps {
		if !a.dirty || !a.read {
			continue
		}
		a.dirty, a.saved = false, maps.Clone(a.seen)
		if len(a.seen) == 0 {
			return name, a, nil, nil
		}
		mac, err := t.mac(name, a)
		if err != nil {
			return name, a, nil, err
		}
		raw, err = json.Marshal(techRecord{Login: mac, Long: a.long, Addresses: a.seen})
		return name, a, raw, err
	}
	return "", nil, nil, nil
}

func (t *techAddrs) write(name string, raw []byte) error {
	if raw != nil {
		return t.st.Put(store.BucketSettings, techAddrPrefix+name, raw)
	}
	if err := t.st.Delete(store.BucketSettings, techAddrPrefix+name); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// expiredAddr reports whether an address is no longer known.
func expiredAddr(last, now time.Time) bool { return now.Sub(last) >= techAddrKeep }

// bound drops the addresses over the limit, those that signed in the
// longest ago.
func (a *techApp) bound() {
	for len(a.seen) > maxTechAddrs {
		a.forget(slices.MinFunc(slices.Collect(maps.Keys(a.seen)), func(x, y string) int { return a.seen[x].Compare(a.seen[y]) }))
	}
}

func (a *techApp) forget(ip string) {
	delete(a.seen, ip)
	delete(a.fails, ip)
}

// known reports whether the technical login of the application signed in
// from the address and its password is long enough for the address to stay
// open.
func (t *techAddrs) known(profile, ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.knownNow(t.apps[profile], ip, t.now())
}

func (t *techAddrs) knownNow(a *techApp, ip string, now time.Time) bool {
	if a == nil || !a.long {
		return false
	}
	last, ok := a.seen[ip]
	return ok && !expiredAddr(last, now)
}

// signedIn records a right sign-in from an address; chars are the
// characters of the password.
func (t *techAddrs) signedIn(profile, ip string, chars int, at time.Time) {
	if t.learn(profile, ip, chars >= minClientPassword, at.UTC()) {
		t.flush()
	}
}

// learn reports whether the store has to know of the sign-in.
func (t *techAddrs) learn(profile, ip string, long bool, at time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.apps[profile]
	if a == nil || ip == "" {
		return false
	}
	if a.long != long || at.Sub(a.saved[ip]) >= techAddrSave {
		a.dirty = true
	}
	a.long, a.seen[ip] = long, at
	a.bound()
	return a.dirty
}

// failed records a wrong password; one from an address that is not known
// is left to the limits (SPEC §42.7).
func (t *techAddrs) failed(profile, ip string, at time.Time) {
	t.mu.Lock()
	a := t.apps[profile]
	if !t.knownNow(a, ip, t.now()) {
		t.mu.Unlock()
		return
	}
	f := a.fails[ip]
	if f == nil || at.Sub(f.last) >= a.login.window {
		f = &techFails{since: at}
		a.fails[ip] = f
	}
	f.n++
	f.last = at
	ev, tell := f.event(profile, ip, a.login, at)
	t.mu.Unlock()
	if tell {
		t.ev.Emit(ev)
	}
}

// event is the event of the wrong passwords no event has named yet: the
// first one at account.max_failures of them, then one per account.window.
func (f *techFails) event(profile, ip string, l techLogin, at time.Time) (events.Event, bool) {
	if f.n < l.maxFailures || f.n == f.told || f.told > 0 && at.Sub(f.toldAt) < l.window {
		return events.Event{}, false
	}
	ev := events.Event{Event: events.TechnicalLoginFailed, Level: events.LevelMedium, Profile: profile, ClientIP: ip,
		Data: map[string]any{"profile": profile, "count": f.n - f.told}}
	f.told, f.toldAt = f.n, at
	return ev, true
}

// alerts are the known addresses with wrong passwords, one alert each; it
// ends once account.window has passed without another one.
func (t *techAddrs) alerts() []api.Alert {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	var out []api.Alert
	for _, name := range sortedKeys(t.apps) {
		a := t.apps[name]
		for _, ip := range sortedKeys(a.fails) {
			if f := a.fails[ip]; f.n >= a.login.maxFailures && now.Sub(f.last) < a.login.window {
				out = append(out, api.Alert{Since: f.since, Object: name, Address: ip, Failures: f.n})
			}
		}
	}
	return out
}

// sweep names the wrong passwords no event has named, forgets the runs that
// ended and, once a day, the addresses without a right sign-in for
// techAddrKeep, those of applications that are gone among them.
func (t *techAddrs) sweep(now time.Time) {
	t.mu.Lock()
	var told []events.Event
	for name, a := range t.apps {
		for ip, f := range a.fails {
			if ev, tell := f.event(name, ip, a.login, now); tell {
				told = append(told, ev)
			}
			if now.Sub(f.last) >= a.login.window {
				delete(a.fails, ip)
			}
		}
	}
	expire := now.Sub(t.swept) >= techAddrSave
	if expire {
		t.swept = now
		t.expire(now)
	}
	t.mu.Unlock()
	for i := range told {
		t.ev.Emit(told[i])
	}
	if expire {
		t.flush()
		t.expireGone(now)
	}
}

// expire drops the addresses older than techAddrKeep; t.mu must be held.
func (t *techAddrs) expire(now time.Time) {
	for _, a := range t.apps {
		for ip, last := range a.seen {
			if expiredAddr(last, now) {
				a.forget(ip)
				a.dirty = true
			}
		}
	}
}

// expireGone cleans the records of the applications the configuration does
// not have any more.
func (t *techAddrs) expireGone(now time.Time) {
	t.saving.Lock()
	defer t.saving.Unlock()
	t.mu.Lock()
	usable, served := t.usable(), map[string]bool{}
	for name := range t.apps {
		served[techAddrPrefix+name] = true
	}
	t.mu.Unlock()
	if !usable {
		return
	}
	puts, drops := map[string][]byte{}, []string{}
	err := t.st.ForEachPrefix(store.BucketSettings, techAddrPrefix, func(key string, raw []byte) error {
		if served[key] {
			return nil
		}
		var rec techRecord
		if json.Unmarshal(raw, &rec) != nil {
			rec.Addresses = nil // no address can be read, none is kept
		}
		n := len(rec.Addresses)
		maps.DeleteFunc(rec.Addresses, func(_ string, last time.Time) bool { return expiredAddr(last, now) })
		if len(rec.Addresses) == 0 {
			drops = append(drops, key)
			return nil
		}
		if len(rec.Addresses) == n {
			return nil
		}
		out, err := json.Marshal(rec)
		puts[key] = out
		return err
	})
	if err == nil && len(puts)+len(drops) > 0 {
		err = t.st.Update(store.BucketSettings, puts, drops)
	}
	if err != nil {
		t.log.Warn("the known addresses of removed applications are not cleaned", "err", err)
	}
}

// technicalAlerts are the known addresses of applications with wrong
// passwords of their technical login.
func (d *daemon) technicalAlerts() []api.Alert { return d.state.tech.alerts() }
