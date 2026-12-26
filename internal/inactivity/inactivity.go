// Package inactivity keeps the lock for inactivity (SPEC §34): an account
// that did nothing for longer than a limit is locked in ALDAP, and access
// to one application is taken away when the person has not signed in to
// it for longer than its limit. Nothing is written to the directory.
//
// The store keeps, in store.BucketInactivity: the locks, the last bind of
// an account in each application, when the counting of an account
// started, and since when each limit is in force, so that a limit turned
// on or shortened locks nobody earlier than the warning period after the
// change.
package inactivity

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"aldap/internal/store"
)

// Store is the part of the store the lock for inactivity uses.
type Store interface {
	Locked() bool
	Keys(bucket string) ([]string, error)
	Put(bucket, key string, value []byte) error
	Update(bucket string, puts map[string][]byte, deletes []string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Reasons of a refused bind (bind_blocked).
const (
	ReasonAccount = "account_inactive"
	ReasonApp     = "app_inactive"
)

// bindRefresh is how often the last bind of an account in an application
// is written again: the limits are days long, and a bind does not write
// the store every time.
const bindRefresh = time.Hour

// Keys of the records: a lock of an account (la/<key>) or of its access
// to an application (lp/<profile>/<key>), the last bind in an application
// (b/<profile>/<key>), the start of the counting of an account (sa/<key>)
// or in an application (sp/<profile>/<key>), and a limit in force (ra, or
// rp/<profile>).
const (
	prefixLockAccount  = "la/"
	prefixLockApp      = "lp/"
	prefixBind         = "b/"
	prefixStartAccount = "sa/"
	prefixStartApp     = "sp/"
	keyLimitAccount    = "ra"
	prefixLimitApp     = "rp/"
)

// hashKeyLen is the length of an account key made of a DN or of a value of
// id_attribute (hex SHA-256).
const hashKeyLen = 64

// Lock is a lock for inactivity: when it was set and the limit then in
// force.
type Lock struct {
	At    time.Time `json:"at"`
	After int64     `json:"after_s"`
}

// AfterD is the limit of the lock as a duration.
func (l Lock) AfterD() time.Duration { return time.Duration(l.After) * time.Second }

// start is when the counting of an account began: Initial marks an
// account that already had access when the limit was turned on, whose
// counting runs from its last action (or from the change without one).
type start struct {
	At      time.Time `json:"at"`
	Initial bool      `json:"initial,omitempty"`
}

// limitRecord is a limit last seen (seconds), since when it is in force,
// and whether a pass already saw every account under it.
type limitRecord struct {
	MaxS  int64     `json:"max_s"`
	Since time.Time `json:"since"`
	Swept bool      `json:"swept,omitempty"`
}

// stamp is a time kept alone.
type stamp struct {
	At time.Time `json:"at"`
}

// Rule is a limit and its warning period; After = 0: no rule.
type Rule struct {
	After, Warning time.Duration
}

// Limits are the rules in force: the account and each application by
// profile name.
type Limits struct {
	Account Rule
	Apps    map[string]Rule
}

// any reports whether a rule is in force.
func (l Limits) any() bool {
	if l.Account.After > 0 {
		return true
	}
	for _, r := range l.Apps {
		if r.After > 0 {
			return true
		}
	}
	return false
}

// Account is an account a pass looks at: its key, the profiles whose
// copies hold it, the last action of its mark of activity (zero: none)
// and whether it is exempt (the service account of an upstream, the
// emergency administrator).
type Account struct {
	Key      string
	Name     string
	Profiles []string
	Last     time.Time
	Exempt   bool
}

// Locked is a lock a pass has just set: Profile is empty for the account.
type Locked struct {
	Key, Name, Profile string
	After              time.Duration
}

// Tracker keeps the lock for inactivity. It is safe for concurrent use.
type Tracker struct {
	st  Store
	now func() time.Time
	// op serializes the passes and the changes of the records: two
	// passes at once would lock an account twice.
	op sync.Mutex

	mu    sync.RWMutex
	locks map[string]Lock
	// pending: the records cannot be read, the locks are known by their
	// keys alone. left are the account keys the last move left behind.
	pending bool
	left    map[string]bool
	limits  Limits
	// written is the time of the last write of a bind, by record key.
	written map[string]time.Time
}

// New returns a tracker over st; now is the clock (nil: time.Now).
func New(st Store, now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{st: st, now: now, locks: map[string]Lock{}, written: map[string]time.Time{}}
}

func lockKey(key, profile string) string {
	if profile == "" {
		return prefixLockAccount + key
	}
	return prefixLockApp + profile + "/" + key
}

func isLock(key string) bool {
	return strings.HasPrefix(key, prefixLockAccount) || strings.HasPrefix(key, prefixLockApp)
}

// SplitKey cuts a record key before the account key at its end; account is
// "" for the record of a limit, which is of no account.
func SplitKey(key string) (before, account string) {
	for _, p := range []string{prefixLockAccount, prefixLockApp, prefixBind, prefixStartAccount, prefixStartApp} {
		if strings.HasPrefix(key, p) {
			// A profile name may hold a slash, an account key does not.
			i := strings.LastIndexByte(key, '/') + 1
			return key[:i], key[i:]
		}
	}
	return key, ""
}

// IsLock reports that the record key, or its part before the account key,
// is of a lock.
func IsLock(key string) bool { return isLock(key) }

// Alone runs fn while no pass and no change of the records runs: the
// records move to new account keys (SPEC §16.1). Load reads the locks after
// it.
func (t *Tracker) Alone(fn func() error) error {
	if t == nil {
		return fn()
	}
	t.op.Lock()
	defer t.op.Unlock()
	return fn()
}

// Load reads the locks into memory: called once the store is open and
// again after it was unlocked. While the store is locked, or its records
// cannot be read, the keys alone still lock (with no date), as the ALDAP
// blocks do; the error is returned.
func (t *Tracker) Load() error {
	keys, err := t.st.Keys(store.BucketInactivity)
	if err != nil {
		return fmt.Errorf("inactivity: %w", err)
	}
	pending := func() map[string]Lock {
		m := map[string]Lock{}
		for _, k := range keys {
			if isLock(k) {
				m[k] = Lock{}
			}
		}
		return m
	}
	var loadErr error
	locks, byKey := map[string]Lock{}, t.st.Locked()
	if byKey {
		locks = pending()
	} else {
		err := t.st.ForEach(store.BucketInactivity, func(key string, raw []byte) error {
			if !isLock(key) {
				return nil
			}
			var l Lock
			if err := json.Unmarshal(raw, &l); err != nil {
				return fmt.Errorf("record %s: %w", key, store.ErrCorrupted)
			}
			locks[key] = l
			return nil
		})
		if err != nil {
			locks, byKey = pending(), true
			loadErr = fmt.Errorf("inactivity: %w", err)
		}
	}
	t.mu.Lock()
	t.locks, t.pending = locks, byKey
	t.mu.Unlock()
	return loadErr
}

// SetLeft names the account keys whose records stayed under them when the
// records of the accounts last moved (SPEC §16.1).
func (t *Tracker) SetLeft(keys []string) {
	if t == nil {
		return
	}
	left := make(map[string]bool, len(keys))
	for _, k := range keys {
		left[k] = true
	}
	t.mu.Lock()
	t.left = left
	t.mu.Unlock()
}

// LeftRefusal is Refusal for a key the account had under an earlier key
// scheme: only a lock that stayed there counts, or any while the locks are
// known by their keys alone.
func (t *Tracker) LeftRefusal(key, profile string) string {
	if t == nil {
		return ""
	}
	t.mu.RLock()
	stayed := t.pending || t.left[key]
	t.mu.RUnlock()
	if !stayed {
		return ""
	}
	return t.Refusal(key, profile)
}

// Unread reports whether somebody is locked in profile whose account
// cannot be told: the locks are known by their keys alone, and one is under
// a hash of a DN or of an attribute, unlike the shorter objectGUID.
func (t *Tracker) Unread(profile string) bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.pending {
		return false
	}
	app := lockKey("", profile)
	for k := range t.locks {
		before, account := SplitKey(k)
		if len(account) == hashKeyLen && (before == prefixLockAccount || before == app) {
			return true
		}
	}
	return false
}

// Adopt moves the locks that stayed under the former keys of pairs to the
// new ones, whose accounts are in a copy of the directory again: they can
// be lifted then. It returns how many moved.
func (t *Tracker) Adopt(pairs map[string]string) (int, error) {
	return t.rekey(pairs, func(key string) bool { return t.left[key] })
}

// Follow moves the locks of the accounts whose entries have another DN now
// from the former keys of pairs to the new ones. It returns how many moved.
func (t *Tracker) Follow(pairs map[string]string) (int, error) {
	return t.rekey(pairs, func(string) bool { return true })
}

// rekey moves the locks under those keys of pairs that may says; may is
// called with mu held.
func (t *Tracker) rekey(pairs map[string]string, may func(key string) bool) (int, error) {
	if t == nil || len(pairs) == 0 {
		return 0, nil
	}
	t.op.Lock()
	defer t.op.Unlock()
	t.mu.RLock()
	moves := map[string]string{}
	if !t.pending {
		for k := range t.locks {
			before, account := SplitKey(k)
			if to := pairs[account]; to != "" && to != account && may(account) {
				moves[k] = before + to
			}
		}
	}
	t.mu.RUnlock()
	if len(moves) == 0 {
		return 0, nil
	}
	puts, deletes, locks := map[string][]byte{}, []string(nil), map[string]Lock{}
	t.mu.RLock()
	for from, to := range moves {
		deletes = append(deletes, from)
		if _, ok := t.locks[to]; ok {
			continue // locked under the new key already
		}
		raw, err := json.Marshal(t.locks[from])
		if err != nil {
			t.mu.RUnlock()
			return 0, fmt.Errorf("inactivity: %w", err)
		}
		puts[to], locks[to] = raw, t.locks[from]
	}
	t.mu.RUnlock()
	if err := t.st.Update(store.BucketInactivity, puts, deletes); err != nil {
		return 0, fmt.Errorf("inactivity: %w", err)
	}
	t.mu.Lock()
	for _, k := range deletes {
		delete(t.locks, k)
	}
	maps.Copy(t.locks, locks)
	t.mu.Unlock()
	return len(moves), nil
}

// Refusal is the reason a bind of the account key in profile is refused
// for inactivity: ReasonAccount, ReasonApp or "".
func (t *Tracker) Refusal(key, profile string) string {
	if t == nil || key == "" {
		return ""
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if _, ok := t.locks[lockKey(key, "")]; ok {
		return ReasonAccount
	}
	if _, ok := t.locks[lockKey(key, profile)]; ok && profile != "" {
		return ReasonApp
	}
	return ""
}

// LockedKeys returns the keys of the accounts with a lock for inactivity,
// of the account or of an application: traces of the account (SPEC §32.3).
func (t *Tracker) LockedKeys() map[string]bool {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]bool, len(t.locks))
	for k := range t.locks {
		out[k[strings.LastIndexByte(k, '/')+1:]] = true
	}
	return out
}

// Active reports whether a bind in profile needs the account it is of: a
// limit is in force for it, or somebody is locked, whole or there.
func (t *Tracker) Active(profile string) bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.on(profile) {
		return true
	}
	app := lockKey("", profile)
	for k := range t.locks {
		if strings.HasPrefix(k, prefixLockAccount) || strings.HasPrefix(k, app) {
			return true
		}
	}
	return false
}

// AccountLocked reports the lock of the whole account key.
func (t *Tracker) AccountLocked(key string) (Lock, bool) {
	if t == nil || key == "" {
		return Lock{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	l, ok := t.locks[lockKey(key, "")]
	return l, ok
}

// on reports whether a rule needs the binds of profile: the rule of the
// account or of the application.
func (t *Tracker) on(profile string) bool {
	return t.limits.Account.After > 0 || t.limits.Apps[profile].After > 0
}

// Bound marks a successful bind of the account key in profile: the
// activity of the account in that application. It is written only while
// a rule needs it, at most once per bindRefresh.
func (t *Tracker) Bound(key, profile string) error {
	if t == nil || key == "" || profile == "" {
		return nil
	}
	now := t.now().UTC()
	rk := prefixBind + profile + "/" + key
	t.mu.Lock()
	if !t.on(profile) || now.Sub(t.written[rk]) < bindRefresh {
		t.mu.Unlock()
		return nil
	}
	t.written[rk] = now
	t.mu.Unlock()
	raw, err := json.Marshal(stamp{At: now})
	if err != nil {
		return fmt.Errorf("inactivity: %w", err)
	}
	if err := t.st.Put(store.BucketInactivity, rk, raw); err != nil {
		t.mu.Lock()
		delete(t.written, rk)
		t.mu.Unlock()
		return fmt.Errorf("inactivity: %w", err)
	}
	return nil
}

// records is the content of the bucket, read for one pass.
type records struct {
	locks  map[string]Lock
	binds  map[string]time.Time
	starts map[string]start
	limits map[string]limitRecord
}

func (t *Tracker) read() (records, error) {
	r := records{locks: map[string]Lock{}, binds: map[string]time.Time{}, starts: map[string]start{}, limits: map[string]limitRecord{}}
	err := t.st.ForEach(store.BucketInactivity, func(key string, raw []byte) error {
		switch {
		case isLock(key):
			var l Lock
			if json.Unmarshal(raw, &l) == nil {
				r.locks[key] = l
			}
		case strings.HasPrefix(key, prefixBind):
			var s stamp
			if json.Unmarshal(raw, &s) == nil {
				r.binds[key] = s.At
			}
		case strings.HasPrefix(key, prefixStartAccount), strings.HasPrefix(key, prefixStartApp):
			var s start
			if json.Unmarshal(raw, &s) == nil {
				r.starts[key] = s
			}
		case key == keyLimitAccount, strings.HasPrefix(key, prefixLimitApp):
			var l limitRecord
			if json.Unmarshal(raw, &l) == nil {
				r.limits[key] = l
			}
		}
		return nil
	})
	if err != nil {
		return r, fmt.Errorf("inactivity: %w", err)
	}
	return r, nil
}

// Note records the rules in force. A limit turned on or shortened is in
// force from now; a longer one keeps the time of the earlier change. A
// rule turned off loses its record and the records only it needed: the
// starts of its counting and, once no rule is left, the binds. The locks
// stay until an operator or administrator gives access back.
func (t *Tracker) Note(l Limits) error {
	t.op.Lock()
	defer t.op.Unlock()
	r, err := t.read()
	if err != nil {
		return err
	}
	now := t.now().UTC()
	rules := map[string]Rule{keyLimitAccount: l.Account}
	for profile, rule := range l.Apps {
		rules[prefixLimitApp+profile] = rule
	}
	puts := map[string][]byte{}
	for key, rule := range rules {
		rec, ok := r.limits[key]
		next, put := limitChange(rec, ok, rule, now)
		if !put {
			continue
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("inactivity: %w", err)
		}
		puts[key] = raw
	}
	if deletes := r.unneeded(l); len(puts) > 0 || len(deletes) > 0 {
		if err := t.st.Update(store.BucketInactivity, puts, deletes); err != nil {
			return fmt.Errorf("inactivity: %w", err)
		}
	}
	t.mu.Lock()
	t.limits = Limits{Account: l.Account, Apps: maps.Clone(l.Apps)}
	t.mu.Unlock()
	return nil
}

// limitChange is the record of a limit under rule: a limit turned on or
// shortened is in force from now, a longer one keeps the time of the
// earlier change; put is false when nothing changes (or the rule is off).
func limitChange(rec limitRecord, ok bool, rule Rule, now time.Time) (next limitRecord, put bool) {
	secs := int64(rule.After / time.Second)
	switch {
	case secs <= 0, ok && secs == rec.MaxS:
		return rec, false
	case !ok || secs < rec.MaxS:
		return limitRecord{MaxS: secs, Since: now}, true
	}
	rec.MaxS = secs
	return rec, true
}

// unneeded returns the records no rule of l needs: the limits turned off,
// the starts of their counting and, without any rule, the binds.
func (r records) unneeded(l Limits) []string {
	var out []string
	for key := range r.limits {
		profile, app := strings.CutPrefix(key, prefixLimitApp)
		if app && l.Apps[profile].After <= 0 || !app && l.Account.After <= 0 {
			out = append(out, key)
		}
	}
	for key := range r.starts {
		rest, app := strings.CutPrefix(key, prefixStartApp)
		// The key of an account has no slash; a profile name may.
		if app && l.Apps[rest[:max(strings.LastIndexByte(rest, '/'), 0)]].After <= 0 || !app && l.Account.After <= 0 {
			out = append(out, key)
		}
	}
	if !l.any() {
		for key := range r.binds {
			out = append(out, key)
		}
	}
	return out
}

// lockAt is when an account counted from last locks under rule, the limit
// in force since since: never earlier than the warning period after the
// change.
func lockAt(last time.Time, rule Rule, since time.Time) time.Time {
	at := last.Add(rule.After)
	if grace := since.Add(rule.Warning); grace.After(at) {
		return grace
	}
	return at
}

// due is when the account whose counting is kept under startKey locks
// under rule, the limit recorded as rec, with its last action last. The
// start of an account seen for the first time is now (Initial while the
// limit has not seen every account yet); found is false then.
func (r records) due(startKey string, last time.Time, rule Rule, rec limitRecord, now time.Time) (at time.Time, st start, found bool) {
	st, found = r.starts[startKey]
	if !found {
		st = start{At: now, Initial: !rec.Swept}
	}
	from := last
	if !st.Initial && st.At.After(from) {
		from = st.At
	}
	if from.IsZero() {
		from = rec.Since
	}
	return lockAt(from, rule, rec.Since), st, found
}

// lastBinds returns the last bind of each account in any application.
func lastBinds(binds map[string]time.Time) map[string]time.Time {
	out := make(map[string]time.Time, len(binds))
	for k, at := range binds {
		key := k[strings.LastIndexByte(k, '/')+1:]
		if at.After(out[key]) {
			out[key] = at
		}
	}
	return out
}

// sweep is one pass of Sweep over the records r; anyBind is the last
// bind of each account in any application.
type sweep struct {
	r       records
	now     time.Time
	puts    map[string][]byte
	visited map[string]bool
	anyBind map[string]time.Time
	out     []Locked
}

// account counts one account under the rule of the account (its last
// action: the mark of activity or a bind anywhere) and the rules of its
// applications (a bind in that application).
func (s *sweep) account(a Account, l Limits) error {
	if rec, ok := s.r.limits[keyLimitAccount]; ok && l.Account.After > 0 {
		last := a.Last
		if b := s.anyBind[a.Key]; b.After(last) {
			last = b
		}
		if err := s.check(a, prefixStartAccount+a.Key, "", last, l.Account, rec); err != nil {
			return err
		}
	}
	for _, p := range a.Profiles {
		rule := l.Apps[p]
		rec, ok := s.r.limits[prefixLimitApp+p]
		if rule.After <= 0 || !ok {
			continue
		}
		if err := s.check(a, prefixStartApp+p+"/"+a.Key, p, s.r.binds[prefixBind+p+"/"+a.Key], rule, rec); err != nil {
			return err
		}
	}
	return nil
}

// finish marks every limit as having seen every account (an account that
// appears later counts from when it got access) and returns the starts of
// the accounts no longer in a selection.
func (s *sweep) finish() ([]string, error) {
	for key, rec := range s.r.limits {
		if !rec.Swept {
			rec.Swept = true
			if err := s.put(key, rec); err != nil {
				return nil, err
			}
		}
	}
	var deletes []string
	for key := range s.r.starts {
		if !s.visited[key] {
			deletes = append(deletes, key)
		}
	}
	return deletes, nil
}

func (s *sweep) put(key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("inactivity: %w", err)
	}
	s.puts[key] = raw
	return nil
}

// check counts the account under one rule: the start of its counting
// kept under startKey (created for an account seen for the first time:
// Initial while the limit has not seen every account yet), its last
// action, and the lock it gets past the limit.
func (s *sweep) check(a Account, startKey, profile string, last time.Time, rule Rule, rec limitRecord) error {
	s.visited[startKey] = true
	at, st, found := s.r.due(startKey, last, rule, rec, s.now)
	if !found {
		s.r.starts[startKey] = st
		if err := s.put(startKey, st); err != nil {
			return err
		}
	}
	lk := lockKey(a.Key, profile)
	if _, locked := s.r.locks[lk]; locked || s.now.Before(at) {
		return nil
	}
	lock := Lock{At: s.now, After: int64(rule.After / time.Second)}
	s.r.locks[lk] = lock
	if err := s.put(lk, lock); err != nil {
		return err
	}
	s.out = append(s.out, Locked{Key: a.Key, Name: a.Name, Profile: profile, After: rule.After})
	return nil
}

// Sweep looks at the accounts of the copies under the rules last noted
// and locks those inactive for longer than a limit; accounts is every
// account of every copy. It returns the locks it has just set. The start
// of the counting of an account no longer in a selection is dropped: the
// counting starts again when it gets access again.
func (t *Tracker) Sweep(accounts []Account) ([]Locked, error) {
	t.mu.RLock()
	l := Limits{Account: t.limits.Account, Apps: maps.Clone(t.limits.Apps)}
	t.mu.RUnlock()
	if !l.any() {
		return nil, nil
	}
	t.op.Lock()
	defer t.op.Unlock()
	r, err := t.read()
	if err != nil {
		return nil, err
	}
	s := &sweep{r: r, now: t.now().UTC(), puts: map[string][]byte{}, visited: map[string]bool{}, anyBind: lastBinds(r.binds)}
	for _, a := range accounts {
		if a.Exempt || a.Key == "" {
			continue
		}
		if err := s.account(a, l); err != nil {
			return nil, err
		}
	}
	deletes, err := s.finish()
	if err != nil {
		return nil, err
	}
	if len(s.puts) > 0 || len(deletes) > 0 {
		if err := t.st.Update(store.BucketInactivity, s.puts, deletes); err != nil {
			return nil, fmt.Errorf("inactivity: %w", err)
		}
	}
	t.mu.Lock()
	for _, o := range s.out {
		k := lockKey(o.Key, o.Profile)
		t.locks[k] = r.locks[k]
	}
	t.mu.Unlock()
	return s.out, nil
}

// ErrNotLocked is returned by Restore for an account or an access that is
// not locked for inactivity.
var ErrNotLocked = errors.New("not locked for inactivity")

// Restore gives back the account key (profile "") or its access to the
// application profile; the counting starts again from now.
func (t *Tracker) Restore(key, profile string) (Lock, error) {
	if key == "" {
		return Lock{}, ErrNotLocked
	}
	t.op.Lock()
	defer t.op.Unlock()
	lk := lockKey(key, profile)
	t.mu.RLock()
	lock, ok := t.locks[lk]
	t.mu.RUnlock()
	if !ok {
		return Lock{}, ErrNotLocked
	}
	now := t.now().UTC()
	puts := map[string][]byte{}
	var err error
	if profile == "" {
		puts[prefixStartAccount+key], err = json.Marshal(start{At: now})
	} else {
		puts[prefixBind+profile+"/"+key], err = json.Marshal(stamp{At: now})
	}
	if err != nil {
		return Lock{}, fmt.Errorf("inactivity: %w", err)
	}
	if err := t.st.Update(store.BucketInactivity, puts, []string{lk}); err != nil {
		return Lock{}, fmt.Errorf("inactivity: %w", err)
	}
	t.mu.Lock()
	delete(t.locks, lk)
	t.mu.Unlock()
	return lock, nil
}

// Forget deletes every record of the account key: its data are deleted
// (SPEC §27.5).
func (t *Tracker) Forget(key string) error {
	if key == "" {
		return nil
	}
	t.op.Lock()
	defer t.op.Unlock()
	var deletes []string
	err := t.st.ForEach(store.BucketInactivity, func(k string, _ []byte) error {
		if strings.HasSuffix(k, "/"+key) {
			deletes = append(deletes, k)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("inactivity: %w", err)
	}
	if len(deletes) == 0 {
		return nil
	}
	if err := t.st.Update(store.BucketInactivity, nil, deletes); err != nil {
		return fmt.Errorf("inactivity: %w", err)
	}
	t.mu.Lock()
	for _, k := range deletes {
		delete(t.locks, k)
		delete(t.written, k)
	}
	t.mu.Unlock()
	return nil
}
