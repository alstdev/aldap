// Package ratelimit enforces the [ratelimit] policy of SPEC §3.4/§9: per-IP
// and per-account failure windows with locks, token buckets for binds and
// searches, the negative cache, progressive delays, constant-time bind
// failures, allowlists, tarpit and lockdown. State lives in memory only.
//
// A Limiter holds the shared state of the process; a Policy applies the
// effective configuration of one profile to it ([profile.<name>.ratelimit]
// overrides). The Limiter implements the Locker the virtual directory uses
// for honeytoken hits.
package ratelimit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/applog"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/metrics"
)

// Block reasons (SPEC §6 bind_blocked.reason).
const (
	ReasonIPLocked      = "ip_locked"
	ReasonAccountLocked = "account_locked"
	ReasonNegativeCache = "negative_cache"
	ReasonLockdown      = "lockdown"
	ReasonRateLimited   = "rate_limited"
)

// Lock targets and sources (SPEC §6 lock/unlock).
const (
	TargetIP      = "ip"
	TargetAccount = "account"

	// ScopeApp closes sign-in to one application (profile), ScopeAll to
	// every application and the user page, ScopeDirectory to every
	// profile whose passwords the directory checks (SPEC §38.1, §38.3).
	ScopeApp       = "app"
	ScopeAll       = "all"
	ScopeDirectory = "directory"

	SourceRatelimit  = "ratelimit"
	SourceIDs        = "ids"
	SourceAPI        = "api"
	SourcePanel      = "panel"
	SourceHoneytoken = "honeytoken"
	SourceExpiry     = "expiry"
)

// Options tune a Limiter.
type Options struct {
	Events events.Sink
	Logger *slog.Logger
	Now    func() time.Time
	// Salt for password hashing; random per process when nil.
	Salt []byte
	// MaxEntries bounds every state table (default 100000).
	MaxEntries int
	// Metrics publishes locks_active (nil = none).
	Metrics *metrics.Metrics
}

// Verdict is the decision of a pre-check.
type Verdict struct {
	// Allowed is false when the request must be refused without upstream.
	Allowed bool
	// Reason is the bind_blocked/rate_limited reason when refused.
	Reason string
	// Code is the LDAP result to answer with when refused.
	Code int
	// Wait is the tarpit delay to apply before answering (allowed or not).
	Wait time.Duration
	// Done releases the tarpit slot; nil when none was taken.
	Done func()
	// Stay marks a refusal of RekeyOrStay: the reservation stays under the
	// presented key, the bind is answered as for an unknown name and the
	// caller calls PostBind with the presented key.
	Stay bool
	// Scope is where the lock that refused the bind applies (ScopeApp,
	// ScopeAll, ScopeDirectory); empty for other refusals.
	Scope string
}

// Outcome is the result of an admitted bind (Policy.Record).
type Outcome struct {
	IP, Account, PwHash string
	OK                  bool
	Reason              string
	// Directory marks a password the directory checked, or got without
	// answering (ReasonNoAnswer): a user bind of an auth = "upstream"
	// profile, of the transition period or of the server an account moves
	// from. Its wrong passwords count towards account_directory (SPEC
	// §38.1).
	Directory bool
	// Forget keeps PwHash out of the negative cache: it does not stand
	// for what was refused (a profile that checks a 2FA code before the
	// directory password hashes the code alone, SPEC §35.2).
	Forget bool
	// Elapsed is how long the bind already took, without the time it
	// waited for a person (Policy.Release).
	Elapsed time.Duration
	// Usual is how long a refusal in this application takes at most, as a
	// rule, before the pause, whatever the name is: the pause of every
	// refusal ends as if it had taken that long (SPEC §3.4,
	// constant_time_bind_fail).
	Usual time.Duration
	// Released marks a bind whose reservation Release gave back already.
	Released bool
}

// LockInfo describes one active lock. Profile is the application of a
// lock with ScopeApp, or the profile an address lock was triggered in.
type LockInfo struct {
	Target   string    `json:"target"`
	Key      string    `json:"key"`
	Scope    string    `json:"scope"`
	Until    time.Time `json:"until"`
	Source   string    `json:"source"`
	Failures int       `json:"failures"`
	Profile  string    `json:"profile,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	// Admin: an administrator set it by hand; only one lifts it (SPEC
	// §43.11).
	Admin bool `json:"admin_only,omitempty"`
}

// ErrAdminLock refuses to lift a lock an administrator set to a caller
// below the role admin.
var ErrAdminLock = errors.New("an administrator set the lock by hand")

type lockEntry struct {
	key      string // the address or the account key
	scope    string
	until    time.Time
	source   string
	failures int
	profile  string
	reason   string
	admin    bool // an administrator set it by hand
}

// lockReq is one lock to set.
type lockReq struct {
	target, scope, profile, key, source, reason string
	until                                       time.Time
	failures                                    int
	admin                                       bool
}

// scopeKey names the failure window, the lock and the lock history of an
// account in a scope: the profile counts only in ScopeApp. A profile
// name never holds a NUL, so the account is everything after the second.
func scopeKey(scope, profile, acct string) string {
	if scope != ScopeApp {
		profile = ""
	}
	return scope + "\x00" + profile + "\x00" + acct
}

// splitScopeKey is the inverse of scopeKey.
func splitScopeKey(k string) (scope, profile, acct string) {
	parts := strings.SplitN(k, "\x00", 3)
	if len(parts) != 3 {
		return "", "", k
	}
	return parts[0], parts[1], parts[2]
}

// window holds the timestamps of failures within a sliding window.
type window struct {
	ts []time.Time
	// run counts the failures since the last quiet span or success, the
	// way a directory counts them for its own lockout: it forgets nothing
	// while the next failure comes before the span has passed. last is
	// the time of the newest failure.
	run  int
	last time.Time
}

func (w *window) add(t time.Time, span time.Duration) {
	w.prune(t, span)
	w.ts = append(w.ts, t)
	w.run++
	w.last = t
}

// count is what a scope locks on: the failures within the window, and in
// the directory also the failures of a slow run (see run).
func (w *window) count(scope string) int {
	switch {
	case w == nil:
		return 0
	case scope == ScopeDirectory:
		return max(len(w.ts), w.run)
	}
	return len(w.ts)
}

func (w *window) prune(now time.Time, span time.Duration) {
	cut := now.Add(-span)
	if !w.last.After(cut) {
		w.run = 0
	}
	i := 0
	for i < len(w.ts) && !w.ts[i].After(cut) {
		i++
	}
	if i > 0 {
		w.ts = append(w.ts[:0], w.ts[i:]...)
	}
}

// distinct is a window of distinct names: the time of the last failure
// of each name within the window.
type distinct struct {
	last   map[string]time.Time
	newest time.Time
}

// add records a failure of name at t and returns the number of distinct
// names in the window.
func (d *distinct) add(name string, t time.Time, span time.Duration) int {
	d.prune(t, span)
	if d.last == nil {
		d.last = map[string]time.Time{}
	}
	d.last[name] = t
	d.newest = t
	return len(d.last)
}

func (d *distinct) prune(now time.Time, span time.Duration) {
	cut := now.Add(-span)
	for k, t := range d.last {
		if !t.After(cut) {
			delete(d.last, k)
		}
	}
}

// distinctCount is the number of distinct names in a window (0 for nil).
func distinctCount(d *distinct) int {
	if d == nil {
		return 0
	}
	return len(d.last)
}

// ipWinKey is the key of the failure window of an address in one
// application.
func ipWinKey(profile, ip string) string { return profile + "\x00" + ip }

// addDistinct records a failure of name in the window of key and returns
// the count of distinct names. A full table drops the windows idle the
// longest instead of forgetting the new failure.
func addDistinct(m map[string]*distinct, key, name string, now time.Time, span time.Duration, maxEntries int) int {
	d := m[key]
	if d == nil {
		if len(m) >= maxEntries {
			evictBatch(m, func(a, b *distinct) bool { return a.newest.Before(b.newest) })
		}
		d = &distinct{}
		m[key] = d
	}
	return d.add(name, now, span)
}

// bucket is a token bucket.
type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time, rps, burst int) bool {
	if b.last.IsZero() {
		b.tokens = float64(burst)
	} else {
		b.tokens += now.Sub(b.last).Seconds() * float64(rps)
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// latencies keeps a bounded sample of successful bind durations for p95.
type latencies struct {
	samples []time.Duration
	next    int
}

const latencySamples = 256

func (l *latencies) add(d time.Duration) {
	if len(l.samples) < latencySamples {
		l.samples = append(l.samples, d)
		return
	}
	l.samples[l.next] = d
	l.next = (l.next + 1) % latencySamples
}

func (l *latencies) p95() time.Duration {
	if len(l.samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), l.samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := (len(cp)*95+99)/100 - 1 // nearest rank
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// Limiter is the shared rate-limit state of the process.
type Limiter struct {
	o    Options
	ev   events.Sink
	log  *slog.Logger
	now  func() time.Time
	salt []byte

	mu sync.Mutex
	// ipFails counts the distinct accounts that failed from an address
	// in one application, keyed by ipWinKey (SPEC §38.2).
	ipFails map[string]*distinct
	// acctFails, acctLocks and ipLocks are keyed by scopeKey: an account
	// has a window and a lock per application, one for all applications
	// and one for the directory (SPEC §38.1); an address is locked in one
	// application by its counter, everywhere by hand or by a trap.
	acctFails map[string]*window
	// loginFails counts the wrong passwords of the technical login of an
	// application per address (ipWinKey, SPEC §42.7).
	loginFails map[string]*window
	ipLocks    map[string]lockEntry
	acctLocks  map[string]lockEntry
	buckets    map[string]*bucket
	// negative is keyed by profile, account and password hash: a password
	// wrong in one application may be the separate password of another
	// (SPEC §31.3).
	negative map[string]time.Time
	delays   map[string]int
	// pending counts the binds admitted to the upstream whose outcome is
	// not recorded yet, per account and scope ("a:" + scopeKey), address
	// of a technical login ("t:"), source address ("i:") and (profile,
	// account, password) ("p:"), so that
	// parallel attempts cannot exceed a failure budget before the first
	// answer arrives.
	pending map[string]*pending
	// relocks remembers recent account locks per scopeKey: a re-lock
	// doubles the duration and one failure right after an expiry locks
	// again.
	relocks  map[string]relock
	lat      latencies
	lockdown bool
	lockSrc  string
	// lockdownAt is when lockdown changed last.
	lockdownAt time.Time
	attackIPs  map[string]struct{}
	tarpitted  int
}

// pendingTTL bounds how long an in-flight reservation counts when its
// outcome is never recorded (a connection that died mid-bind).
const pendingTTL = 2 * time.Minute

// relockMemory is how long a lock makes the next lock of the key longer.
const relockMemory = 24 * time.Hour

// maxLockDuration caps the escalated account lock.
const maxLockDuration = 24 * time.Hour

// pending holds the start times of in-flight binds under one key.
type pending struct {
	ts []time.Time
}

func (p *pending) count(now time.Time) int {
	cut := now.Add(-pendingTTL)
	i := 0
	for i < len(p.ts) && p.ts[i].Before(cut) {
		i++
	}
	if i > 0 {
		p.ts = append(p.ts[:0], p.ts[i:]...)
	}
	return len(p.ts)
}

// relock is the lock history of an account.
type relock struct {
	n     int       // locks so far within relockMemory
	until time.Time // expiry of the last lock
}

// New creates an empty limiter.
func New(o Options) *Limiter {
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = 100000
	}
	salt := o.Salt
	if salt == nil {
		salt = make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			o.Logger.Error("ratelimit: random salt unavailable, hashing without salt", "err", err)
			salt = nil
		}
	}
	return &Limiter{o: o, ev: o.Events, log: o.Logger, now: o.Now, salt: salt,
		ipFails: map[string]*distinct{}, acctFails: map[string]*window{}, loginFails: map[string]*window{}, ipLocks: map[string]lockEntry{}, acctLocks: map[string]lockEntry{},
		buckets: map[string]*bucket{}, negative: map[string]time.Time{}, delays: map[string]int{}, pending: map[string]*pending{},
		relocks: map[string]relock{}, attackIPs: map[string]struct{}{}}
}

// HashPassword returns hex(sha256(salt || password)); the password itself
// is never stored.
func (l *Limiter) HashPassword(password []byte) string {
	h := sha256.New()
	h.Write(l.salt)
	h.Write(password)
	return hex.EncodeToString(h.Sum(nil))
}

// normAccount folds the case of a name and replaces every character that is
// not printed: no account is told from another by one, and a key with one
// could neither be shown nor typed to unlock it.
func normAccount(a string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, strings.TrimSpace(a)))
}

// AccountKey is the key an account is counted under: trimmed and
// lower-cased, with U+FFFD for a character that is not printed and with the
// realm of a UPN (`user@realm`) and the domain of a `DOMAIN\user` name removed, so that every form of one account shares its
// failure budget, lock and negative cache. A DN (a client_bind.dn) is kept
// whole. allow_accounts, lockdown.allow_accounts and the API use the same
// function, so an entry may be written in any form.
func AccountKey(name string) string {
	a := normAccount(name)
	if strings.ContainsRune(a, '=') {
		return a
	}
	if i := strings.IndexByte(a, '@'); i > 0 {
		a = a[:i]
	}
	if i := strings.LastIndexByte(a, '\\'); i >= 0 {
		a = a[i+1:]
	}
	return a
}

// evictBatch removes about one percent of a full table (at least one
// entry), the entries least worth keeping first, so that a flood of keys
// can neither grow the table nor make it refuse new keys.
func evictBatch[V any](m map[string]V, less func(a, b V) bool) {
	n := len(m) / 100
	if n < 1 {
		n = 1
	}
	type kv struct {
		k string
		v V
	}
	all := make([]kv, 0, len(m))
	for k, v := range m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return less(all[i].v, all[j].v) })
	for i := 0; i < n && i < len(all); i++ {
		delete(m, all[i].k)
	}
}

// windowLast is the newest timestamp of a window (zero when empty).
func windowLast(w *window) time.Time {
	if w == nil || len(w.ts) == 0 {
		return time.Time{}
	}
	return w.ts[len(w.ts)-1]
}

// LockIP implements the directory's Locker: a later expiry replaces an
// earlier one; a lock event is emitted.
func (l *Limiter) LockIP(ip string, until time.Time, source string) {
	l.lock(lockReq{target: TargetIP, scope: ScopeAll, key: ip, until: until, source: source})
}

// LockAccount locks an account everywhere (API, console, IDS).
func (l *Limiter) LockAccount(account string, until time.Time, source string) {
	l.lock(lockReq{target: TargetAccount, scope: ScopeAll, key: normAccount(account), until: until, source: source})
}

// Lock locks an IP or an account everywhere with a free-text reason (API,
// console); it reports false for an unknown target. An existing lock that
// lasts longer is kept. admin says that an administrator sets it: then only
// one lifts it (UnlockScope).
func (l *Limiter) Lock(target, key string, until time.Time, source, reason string, admin bool) bool {
	switch target {
	case TargetIP:
	case TargetAccount:
		key = normAccount(key)
	default:
		return false
	}
	l.lock(lockReq{target: target, scope: ScopeAll, key: key, until: until, source: source, reason: reason, admin: admin})
	return true
}

// lockMap returns the table of a target and the key of r in it; the
// caller holds mu.
func (l *Limiter) lockMap(r lockReq) (map[string]lockEntry, string) {
	if r.target == TargetIP {
		return l.ipLocks, scopeKey(r.scope, r.profile, r.key)
	}
	return l.acctLocks, scopeKey(r.scope, r.profile, r.key)
}

// consume drops the failure window a lock of r ends; the caller holds mu.
func (l *Limiter) consume(r lockReq, id string) {
	if r.target != TargetIP {
		delete(l.acctFails, id)
		return
	}
	if r.scope == ScopeApp {
		delete(l.ipFails, ipWinKey(r.profile, r.key))
		delete(l.loginFails, ipWinKey(r.profile, r.key))
	}
	delete(l.delays, r.key)
}

func (l *Limiter) lock(r lockReq) {
	if r.key == "" {
		return
	}
	if r.scope == "" {
		r.scope = ScopeAll
	}
	l.mu.Lock()
	m, id := l.lockMap(r)
	cur, ok := m[id]
	// What an administrator locked stays theirs, whoever sets the later end.
	held := ok && l.now().Before(cur.until)
	r.admin = r.admin || held && cur.admin
	if ok && !r.until.After(cur.until) {
		cur.admin = r.admin
		m[id] = cur
		l.mu.Unlock()
		return
	}
	if !ok && len(m) >= l.o.MaxEntries {
		// Never drop a lock: make room by dropping the locks that expire
		// first (expired ones among them).
		l.log.Warn("ratelimit: lock table full, evicting the locks that expire first", "target", r.target)
		evictBatch(m, func(a, b lockEntry) bool { return a.until.Before(b.until) })
	}
	m[id] = lockEntry{key: r.key, scope: r.scope, until: r.until, source: r.source, failures: r.failures, profile: r.profile, reason: r.reason, admin: r.admin}
	// The failures are consumed by the lock: counting restarts after expiry.
	l.consume(r, id)
	l.mu.Unlock()
	ev := events.Event{Event: events.Lock, Level: events.LevelMedium, Profile: r.profile, Failures: r.failures,
		Data: map[string]any{"target": r.target, "key": r.key, "scope": r.scope, "until": r.until.UTC().Format(time.RFC3339Nano), "source": r.source, "failures": r.failures}}
	if r.scope == ScopeApp {
		ev.Data["profile"] = r.profile
	}
	if r.reason != "" {
		ev.Data["reason"] = r.reason
	}
	if r.target == TargetIP {
		ev.ClientIP = r.key
	} else {
		ev.Account = r.key
	}
	l.ev.Emit(ev)
	l.log.Warn("lock", "target", r.target, "key", applog.Person(r.key), "scope", r.scope, "profile", r.profile, "until", r.until.UTC().Format(time.RFC3339), "source", r.source, "failures", r.failures)
}

// IPLocked reports whether an address is locked in any scope at now and
// until when the longest of its locks lasts; an expired lock is removed
// and reported as unlock{expiry}.
func (l *Limiter) IPLocked(ip string, now time.Time) (time.Time, bool) {
	var until time.Time
	var expired []lockEntry
	l.mu.Lock()
	for id, e := range l.ipLocks {
		if e.key != ip {
			continue
		}
		if !now.Before(e.until) {
			delete(l.ipLocks, id)
			expired = append(expired, e)
			continue
		}
		if e.until.After(until) {
			until = e.until
		}
	}
	l.mu.Unlock()
	for _, e := range expired {
		l.emitUnlock(TargetIP, e, SourceExpiry)
	}
	return until, !until.IsZero()
}

// AccountLocked reports whether the account is locked in any scope at now
// and until when the longest of its locks lasts.
func (l *Limiter) AccountLocked(account string, now time.Time) (time.Time, bool) {
	var until time.Time
	for _, e := range l.AccountLocks(account, now) {
		if e.Until.After(until) {
			until = e.Until
		}
	}
	return until, !until.IsZero()
}

// TotalLocked reports whether the account is locked everywhere (ScopeAll)
// at now: the user page refuses it (SPEC §38.1).
func (l *Limiter) TotalLocked(account string, now time.Time) (time.Time, bool) {
	e, ok := l.lockedEntry(l.acctLocks, TargetAccount, scopeKey(ScopeAll, "", AccountKey(account)), now)
	return e.until, ok
}

// AccountLocks lists the active locks of an account (every scope and
// application), longest first.
func (l *Limiter) AccountLocks(account string, now time.Time) []LockInfo {
	acct := normAccount(account)
	var out []LockInfo
	var expired []lockEntry
	l.mu.Lock()
	for id, e := range l.acctLocks {
		if e.key != acct {
			continue
		}
		if !now.Before(e.until) {
			delete(l.acctLocks, id)
			expired = append(expired, e)
			continue
		}
		out = append(out, e.info(TargetAccount))
	}
	l.mu.Unlock()
	for _, e := range expired {
		l.emitUnlock(TargetAccount, e, SourceExpiry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.After(out[j].Until) })
	return out
}

func (e lockEntry) info(target string) LockInfo {
	return LockInfo{Target: target, Key: e.key, Scope: e.scope, Until: e.until, Source: e.source, Failures: e.failures, Profile: e.profile, Reason: e.reason, Admin: e.admin}
}

// active reports whether the lock id of m is in force; l.mu must be held.
func active(m map[string]lockEntry, id string, now time.Time) bool {
	e, ok := m[id]
	return ok && now.Before(e.until)
}

// lockedEntry returns the lock id of m holds at now; an expired lock is
// removed and reported as unlock{expiry}.
func (l *Limiter) lockedEntry(m map[string]lockEntry, target, id string, now time.Time) (lockEntry, bool) {
	l.mu.Lock()
	e, ok := m[id]
	if ok && !now.Before(e.until) {
		delete(m, id)
		l.mu.Unlock()
		l.emitUnlock(target, e, SourceExpiry)
		return lockEntry{}, false
	}
	l.mu.Unlock()
	return e, ok
}

func (l *Limiter) emitUnlock(target string, e lockEntry, source string) {
	ev := events.Event{Event: events.Unlock, Level: events.LevelLow, Data: map[string]any{"target": target, "key": e.key, "scope": e.scope, "source": source}}
	if e.scope == ScopeApp {
		ev.Data["profile"] = e.profile
		ev.Profile = e.profile
	}
	if target == TargetIP {
		ev.ClientIP = e.key
	} else {
		ev.Account = e.key
	}
	l.ev.Emit(ev)
}

// Unlock removes the locks of an address or of an account in every scope
// and application (API, console); it reports whether one existed. The
// failure windows of the key are cleared too.
func (l *Limiter) Unlock(target, key, source string) bool {
	ok, _ := l.unlock(target, key, source, true) //nolint:errcheck // an administrator lifts every lock
	return ok
}

// adminLocked reports whether an administrator set one of the locks of key
// in m that hold; l.mu must be held.
func (l *Limiter) adminLocked(m map[string]lockEntry, key string) bool {
	now := l.now()
	for _, e := range m {
		if e.key == key && e.admin && now.Before(e.until) {
			return true
		}
	}
	return false
}

func (l *Limiter) unlock(target, key, source string, admin bool) (bool, error) {
	var removed []lockEntry
	locks := l.ipLocks
	if target == TargetAccount {
		key, locks = normAccount(key), l.acctLocks
	}
	l.mu.Lock()
	if !admin && l.adminLocked(locks, key) {
		l.mu.Unlock()
		return false, ErrAdminLock
	}
	if target == TargetAccount {
		for id, e := range l.acctLocks {
			if e.key == key {
				delete(l.acctLocks, id)
				removed = append(removed, e)
			}
		}
		for id := range l.acctFails {
			if _, _, a := splitScopeKey(id); a == key {
				delete(l.acctFails, id)
			}
		}
	} else {
		for id, e := range l.ipLocks {
			if e.key == key {
				delete(l.ipLocks, id)
				removed = append(removed, e)
			}
		}
		for id := range l.ipFails {
			if _, ip, _ := strings.Cut(id, "\x00"); ip == key {
				delete(l.ipFails, id)
			}
		}
		for id := range l.loginFails {
			if _, ip, _ := strings.Cut(id, "\x00"); ip == key {
				delete(l.loginFails, id)
			}
		}
		delete(l.delays, key)
	}
	l.mu.Unlock()
	sort.Slice(removed, func(i, j int) bool { return removed[i].scope+removed[i].profile < removed[j].scope+removed[j].profile })
	for _, e := range removed {
		l.emitUnlock(target, e, source)
	}
	return len(removed) > 0, nil
}

// UnlockScope removes the locks of an address or an account: every lock
// when scope is empty, otherwise the one in scope (Unlock, UnlockIn).
// It refuses an unknown scope, a profile without ScopeApp and, without
// admin, a lock an administrator set (ErrAdminLock).
func (l *Limiter) UnlockScope(target, key, scope, profile, source string, admin bool) (bool, error) {
	switch {
	case scope == "" && profile == "":
		return l.unlock(target, key, source, admin)
	case scope == ScopeApp && profile != "", (scope == ScopeAll || scope == ScopeDirectory) && profile == "":
		return l.unlockIn(target, key, scope, profile, source, admin)
	}
	return false, errors.New("scope must be app with a profile, all or directory")
}

// UnlockIn removes one lock of an address or of an account: the one in
// scope (with profile for ScopeApp); the failure window it consumed is
// cleared too. It reports whether the lock existed.
func (l *Limiter) UnlockIn(target, key, scope, profile, source string) bool {
	ok, _ := l.unlockIn(target, key, scope, profile, source, true) //nolint:errcheck // an administrator lifts every lock
	return ok
}

func (l *Limiter) unlockIn(target, key, scope, profile, source string, admin bool) (bool, error) {
	if target == TargetAccount {
		key = normAccount(key)
	} else if target != TargetIP {
		return false, nil
	}
	if scope != ScopeApp {
		profile = ""
	}
	r := lockReq{target: target, scope: scope, profile: profile, key: key}
	l.mu.Lock()
	m, id := l.lockMap(r)
	e, ok := m[id]
	if ok && !admin && e.admin && l.now().Before(e.until) {
		l.mu.Unlock()
		return false, ErrAdminLock
	}
	if ok {
		delete(m, id)
		l.consume(r, id)
	}
	l.mu.Unlock()
	if ok {
		l.emitUnlock(target, e, source)
	}
	return ok, nil
}

// Locks lists the active locks, oldest expiry first.
func (l *Limiter) Locks() []LockInfo {
	now := l.now()
	l.mu.Lock()
	var out []LockInfo
	for target, m := range map[string]map[string]lockEntry{TargetIP: l.ipLocks, TargetAccount: l.acctLocks} {
		for _, e := range m {
			if now.Before(e.until) {
				out = append(out, e.info(target))
			}
		}
	}
	l.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Until.Equal(out[j].Until) {
			return out[i].Target+out[i].Key+out[i].Scope+out[i].Profile < out[j].Target+out[j].Key+out[j].Scope+out[j].Profile
		}
		return out[i].Until.Before(out[j].Until)
	})
	return out
}

// SetLockdown switches lockdown on or off; a change is a lockdown event.
func (l *Limiter) SetLockdown(on bool, source string) bool {
	l.mu.Lock()
	changed := l.lockdown != on
	l.lockdown, l.lockSrc = on, source
	if changed {
		l.lockdownAt = l.now()
	}
	l.mu.Unlock()
	if !changed {
		return false
	}
	state := "off"
	if on {
		state = "on"
	}
	l.ev.Emit(events.Event{Event: events.Lockdown, Level: events.LevelHigh, Data: map[string]any{"state": state, "source": source}})
	l.log.Warn("lockdown", "state", state, "source", source)
	return true
}

// Lockdown reports the lockdown state and its source.
func (l *Limiter) Lockdown() (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lockdown, l.lockSrc
}

// LockdownSince is when the lockdown state changed last.
func (l *Limiter) LockdownSince() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lockdownAt
}

// SetAttack marks an IP as attacking (tarpit candidate) or clears it.
func (l *Limiter) SetAttack(ip string, on bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if on {
		if len(l.attackIPs) < l.o.MaxEntries {
			l.attackIPs[ip] = struct{}{}
		}
		return
	}
	delete(l.attackIPs, ip)
}

// Attacking reports whether ip is in attack state.
func (l *Limiter) Attacking(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.attackIPs[ip]
	return ok
}

// Sweep drops expired locks (reporting unlock{expiry}), stale failure
// windows, expired negative-cache entries and idle buckets. Call it
// periodically.
func (l *Limiter) Sweep(now time.Time, maxWindow time.Duration) {
	type expired struct {
		target string
		e      lockEntry
	}
	var exp []expired
	l.mu.Lock()
	for k, e := range l.ipLocks {
		if !now.Before(e.until) {
			delete(l.ipLocks, k)
			exp = append(exp, expired{TargetIP, e})
		}
	}
	for k, e := range l.acctLocks {
		if !now.Before(e.until) {
			delete(l.acctLocks, k)
			exp = append(exp, expired{TargetAccount, e})
		}
	}
	for _, m := range []map[string]*window{l.acctFails, l.loginFails} {
		for k, w := range m {
			w.prune(now, maxWindow)
			if len(w.ts) == 0 {
				delete(m, k)
			}
		}
	}
	for k, d := range l.ipFails {
		d.prune(now, maxWindow)
		if len(d.last) == 0 {
			delete(l.ipFails, k)
		}
	}
	for k, until := range l.negative {
		if !now.Before(until) {
			delete(l.negative, k)
		}
	}
	for k, b := range l.buckets {
		if now.Sub(b.last) > maxWindow {
			delete(l.buckets, k)
		}
	}
	for k, p := range l.pending {
		if p.count(now) == 0 {
			delete(l.pending, k)
		}
	}
	for k, r := range l.relocks {
		if now.After(r.until.Add(relockMemory)) {
			delete(l.relocks, k)
		}
	}
	l.o.Metrics.SetLocks(len(l.ipLocks), len(l.acctLocks))
	l.mu.Unlock()
	for _, e := range exp {
		l.emitUnlock(e.target, e.e, SourceExpiry)
	}
}

// Policy applies one profile's effective [ratelimit] to the shared Limiter.
type Policy struct {
	l             *Limiter
	cfg           config.Ratelimit
	profile       string
	allowNets     []*net.IPNet
	allowAccts    map[string]bool
	lockdownNets  []*net.IPNet
	lockdownAccts map[string]bool
	lockCode      int
	// dir marks a profile that may send user passwords to the
	// directory (auth = "upstream", or the transition period and the
	// capture of a password of auth = "local"): its binds reserve and
	// count in the account_directory counter. dirLock marks one whose
	// user passwords the directory checks (auth = "upstream"): the
	// account_directory lock closes it.
	dir, dirLock bool
	// technical is the account key of the technical login of the
	// application (client_bind), "" without one: its wrong passwords count
	// for the address they come from, not for the login (SPEC §42.7).
	technical string
	// known tells an address the technical login signed in from: its wrong
	// passwords do not close it (SPEC §43.7); nil: none is known.
	known func(ip string) bool
	// Sleep performs the delays; replaced in tests.
	Sleep func(time.Duration)
}

// SetDirectory sets how the profile meets the directory counter
// (SPEC §38.1): count, when the profile may send user passwords to the
// directory; lock, when the directory checks every user password of it
// (auth = "upstream") and the directory lock closes it. A profile that
// counts without the lock checks DirectoryLocked itself before it sends
// a password to the directory. Call it before the policy serves binds.
func (p *Policy) SetDirectory(count, lock bool) *Policy {
	p.dir, p.dirLock = count || lock, lock
	return p
}

// SetTechnical names the technical login of the application by the key its
// binds are counted under. A wrong password of it locks the address it came
// from in this application and no other: whoever knows the name of the login
// must not be able to stop the application (SPEC §42.7). An address known
// tells is not locked either: it is the application's own, and what people
// type into its sign-in form comes from there too (SPEC §43.7). known may be
// nil. Call it before the policy serves binds.
func (p *Policy) SetTechnical(login string, known func(ip string) bool) *Policy {
	p.technical, p.known = normAccount(login), known
	return p
}

// isTechnical reports whether acct is the technical login.
func (p *Policy) isTechnical(acct string) bool { return acct != "" && acct == p.technical }

// knownAddress reports whether the technical login signed in from ip.
func (p *Policy) knownAddress(ip string) bool { return p.known != nil && ip != "" && p.known(ip) }

// scopeLimit is the limit of an account counter: ScopeApp is the
// profile's [ratelimit.account], the others are global.
type scopeLimit struct {
	max          int
	window, lock time.Duration
}

func (p *Policy) limit(scope string) scopeLimit {
	switch scope {
	case ScopeAll:
		return scopeLimit{p.cfg.AccountTotal.MaxFailures, p.cfg.AccountTotal.Window.D(), p.cfg.AccountTotal.LockDuration.D()}
	case ScopeDirectory:
		return scopeLimit{p.cfg.AccountDirectory.MaxFailures, p.cfg.AccountDirectory.Window.D(), p.cfg.AccountDirectory.LockDuration.D()}
	}
	return scopeLimit{p.cfg.Account.MaxFailures, p.cfg.Account.Window.D(), p.cfg.Account.LockDuration.D()}
}

// scopes are the account counters a bind of this profile is checked and
// counted against: its application, all applications and, for a profile
// the directory checks, the directory.
func (p *Policy) scopes() []string {
	if p.dir {
		return []string{ScopeApp, ScopeAll, ScopeDirectory}
	}
	return []string{ScopeApp, ScopeAll}
}

// accountLocked returns the refusal of the first lock of acct that closes
// this profile (everywhere, the directory, the application). A lock the
// counters set does not close the technical login: the name is taken here
// only, so the wrong passwords behind that lock were typed in another
// application or on a page, where it is an unknown name (SPEC §43.7).
func (p *Policy) accountLocked(acct string, now time.Time) (Verdict, bool) {
	order := []string{ScopeAll, ScopeApp}
	if p.dirLock {
		order = []string{ScopeAll, ScopeDirectory, ScopeApp}
	}
	for _, sc := range order {
		if e, ok := p.l.lockedEntry(p.l.acctLocks, TargetAccount, scopeKey(sc, p.profile, acct), now); ok && (e.source != SourceRatelimit || !p.isTechnical(acct)) {
			v := p.refuse(ReasonAccountLocked, p.lockCode)
			v.Scope = sc
			return v, true
		}
	}
	return Verdict{}, false
}

// DirectoryLocked reports whether the account_directory lock of the
// account is in force: a bind of the transition period or of the server
// an account moves from does not go to the directory then.
func (p *Policy) DirectoryLocked(account string) bool {
	if !p.cfg.Enabled {
		return false
	}
	acct := normAccount(account)
	if acct == "" || p.allowAccts[acct] {
		return false
	}
	_, ok := p.l.lockedEntry(p.l.acctLocks, TargetAccount, scopeKey(ScopeDirectory, "", acct), p.l.now())
	return ok
}

// Policy builds the policy of a profile; cfg is the merged configuration
// (config.Ratelimit.With).
func (l *Limiter) Policy(profile string, cfg config.Ratelimit) (*Policy, error) {
	p := &Policy{l: l, cfg: cfg, profile: profile, allowAccts: map[string]bool{}, lockdownAccts: map[string]bool{}, Sleep: time.Sleep}
	var err error
	if p.allowNets, err = parseCIDRs(cfg.AllowCIDRs); err != nil {
		return nil, fmt.Errorf("ratelimit.allow_cidrs: %w", err)
	}
	if p.lockdownNets, err = parseCIDRs(cfg.Lockdown.AllowCIDRs); err != nil {
		return nil, fmt.Errorf("ratelimit.lockdown.allow_cidrs: %w", err)
	}
	for _, a := range cfg.AllowAccounts {
		p.allowAccts[AccountKey(a)] = true
	}
	for _, a := range cfg.Lockdown.AllowAccounts {
		p.lockdownAccts[AccountKey(a)] = true
	}
	p.lockCode = ldap.LDAPResultInvalidCredentials
	if cfg.LockResponse == "busy" {
		p.lockCode = ldap.LDAPResultBusy
	}
	return p, nil
}

func parseCIDRs(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range list {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("%q: %w", s, err)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		out = append(out, n)
	}
	return out, nil
}

func inNets(nets []*net.IPNet, ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// Limiter returns the shared limiter.
func (p *Policy) Limiter() *Limiter { return p.l }

// Config returns the effective configuration.
func (p *Policy) Config() config.Ratelimit { return p.cfg }

// Exempt reports whether the source IP is in allow_cidrs: no limits keyed
// by the address (IP lock, ip.* rates, tarpit, progressive delay). Account
// locks, the negative cache and lockdown still apply.
func (p *Policy) Exempt(ip string) bool { return inNets(p.allowNets, ip) }

// lockdownBlocks reports whether lockdown refuses this source/account. The
// application servers of ratelimit.allow_cidrs are served during a lockdown
// like lockdown.allow_cidrs: an attacker must not be able to switch a whole
// application off by triggering lockdown.auto.
func (p *Policy) lockdownBlocks(ip, account string) bool {
	on, _ := p.l.Lockdown()
	if !on {
		return false
	}
	if inNets(p.lockdownNets, ip) || inNets(p.allowNets, ip) {
		return false
	}
	return account == "" || !p.lockdownAccts[normAccount(account)]
}

func (p *Policy) refuse(reason string, code int) Verdict {
	return Verdict{Allowed: false, Reason: reason, Code: code}
}

// tarpit takes a tarpit slot for an attacking IP; it returns the delay and
// the release function, or refuses when the slots are exhausted.
func (p *Policy) tarpit(ip string) (Verdict, bool) {
	if !p.cfg.Tarpit.Enabled || !p.l.Attacking(ip) {
		return Verdict{}, false
	}
	l := p.l
	l.mu.Lock()
	if l.tarpitted >= p.cfg.Tarpit.MaxConns {
		l.mu.Unlock()
		return p.refuse(ReasonRateLimited, p.lockCode), true
	}
	l.tarpitted++
	conns := l.tarpitted
	l.mu.Unlock()
	l.ev.Emit(events.Event{Event: events.Tarpit, Level: events.LevelLow, Profile: p.profile, ClientIP: ip, Data: map[string]any{"ip": ip, "conns": conns}})
	var once sync.Once
	return Verdict{Allowed: true, Wait: p.cfg.Tarpit.Delay.D(), Done: func() {
		once.Do(func() {
			l.mu.Lock()
			l.tarpitted--
			l.mu.Unlock()
		})
	}}, true
}

// PreBind decides whether a bind may proceed to the upstream. pwHash is
// Limiter.HashPassword of the presented password.
func (p *Policy) PreBind(ip, account, pwHash string) Verdict {
	if !p.cfg.Enabled {
		return Verdict{Allowed: true}
	}
	now := p.l.now()
	acct := normAccount(account)
	exempt := p.Exempt(ip)
	if v, closed := p.closed(ip, acct, now); closed {
		return v
	}
	if acct != "" && pwHash != "" && p.cfg.NegativeCacheTTL > 0 && p.negativeHit(acct, pwHash, now) {
		return p.refuse(ReasonNegativeCache, ldap.LDAPResultInvalidCredentials)
	}
	if v, ok := p.reserve(ip, acct, pwHash, exempt, now); !ok {
		return v
	}
	if exempt {
		return Verdict{Allowed: true}
	}
	if ip != "" && !p.take("bind:"+ip, now, p.cfg.IP.BindRPS, p.cfg.IP.BindBurst) {
		p.release(ip, acct, pwHash, exempt)
		return p.refuse(ReasonRateLimited, ldap.LDAPResultBusy)
	}
	if v, ok := p.tarpit(ip); ok {
		if !v.Allowed {
			p.release(ip, acct, pwHash, exempt)
		}
		return v
	}
	return Verdict{Allowed: true}
}

// Closed looks at the lockdown and the locks once more for a bind admitted
// before: one that waited for its person (SPEC §36.1) must not pass a lock
// set meanwhile. It counts and reserves nothing.
func (p *Policy) Closed(ip, account string) (Verdict, bool) {
	if !p.cfg.Enabled {
		return Verdict{}, false
	}
	return p.closed(ip, normAccount(account), p.l.now())
}

// closed returns the refusal of the lockdown or lock that closes the
// profile to the address or the account. allow_cidrs only lifts the limits
// keyed by the source address (IP lock, ip.* rate, tarpit): an application
// server binding for many users must not turn into a way around account
// locks.
func (p *Policy) closed(ip, acct string, now time.Time) (Verdict, bool) {
	if p.lockdownBlocks(ip, acct) {
		return p.refuse(ReasonLockdown, p.lockCode), true
	}
	if sc, _, locked := p.ipLocked(ip, now); locked && !p.Exempt(ip) {
		v := p.refuse(ReasonIPLocked, p.lockCode)
		v.Scope = sc
		return v, true
	}
	if acct == "" || p.allowAccts[acct] {
		return Verdict{}, false
	}
	return p.accountLocked(acct, now)
}

// negKey is the negative-cache key of a (profile, account, password).
func (p *Policy) negKey(acct, pwHash string) string {
	return p.profile + "\x00" + acct + "\x00" + pwHash
}

// negativeHit reports whether (account, password) failed recently in this
// application; an expired entry is dropped.
func (p *Policy) negativeHit(acct, pwHash string, now time.Time) bool {
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	k := p.negKey(acct, pwHash)
	until, ok := p.l.negative[k]
	if ok && !now.Before(until) {
		delete(p.l.negative, k)
		return false
	}
	return ok
}

// pendingKeys are the reservation keys of one bind (empty when not kept):
// one per account scope, or the address of a technical login; the (profile,
// account, password) pair; the address.
func (p *Policy) pendingKeys(ip, acct, pwHash string, exempt bool) (acctKeys []string, pairKey, ipKey string) {
	if acct != "" && !p.allowAccts[acct] {
		switch {
		case !p.isTechnical(acct):
			for _, sc := range p.scopes() {
				acctKeys = append(acctKeys, "a:"+scopeKey(sc, p.profile, acct))
			}
		case ip != "" && !exempt:
			acctKeys = []string{"t:" + ipWinKey(p.profile, ip)}
		}
		if pwHash != "" && p.cfg.NegativeCacheTTL > 0 {
			pairKey = "p:" + p.negKey(acct, pwHash)
		}
	}
	if ip != "" && !exempt {
		ipKey = "i:" + ipWinKey(p.profile, ip)
	}
	return acctKeys, pairKey, ipKey
}

// reserve admits a bind to the upstream only while the failures already
// recorded plus the binds still in flight stay below the budget of the
// account and the source; the same (account, password) pair is admitted
// once at a time. The caller must release the reservation through PostBind
// (or release on a later refusal). It fails closed when the table is full.
func (p *Policy) reserve(ip, acct, pwHash string, exempt bool, now time.Time) (Verdict, bool) {
	acctKeys, pairKey, ipKey := p.pendingKeys(ip, acct, pwHash, exempt)
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(acctKeys) > 0 && p.budgetFull(acctKeys, ip, acct, now) {
		return p.refuse(ReasonRateLimited, p.lockCode), false
	}
	if pairKey != "" && l.pendingCount(pairKey, now) > 0 {
		return p.refuse(ReasonNegativeCache, ldap.LDAPResultInvalidCredentials), false
	}
	if ipKey != "" && active(l.ipLocks, scopeKey(ScopeApp, p.profile, ip), now) {
		return p.refuse(ReasonIPLocked, p.lockCode), false
	}
	if ipKey != "" && p.cfg.IP.MaxFailures > 0 {
		d := l.ipFails[ipWinKey(p.profile, ip)]
		if d != nil {
			d.prune(now, p.cfg.IP.Window.D())
		}
		if distinctCount(d)+l.pendingCount(ipKey, now) >= p.cfg.IP.MaxFailures {
			return p.refuse(ReasonRateLimited, p.lockCode), false
		}
	}
	if !l.addPending(append(acctKeys, pairKey, ipKey), now) {
		// Fail closed: an unknown key with no room is refused.
		l.log.Warn("ratelimit: in-flight table full, bind refused")
		return p.refuse(ReasonRateLimited, p.lockCode), false
	}
	return Verdict{Allowed: true}, true
}

// pendingCount is the number of binds in flight under the key k; l.mu
// must be held.
func (l *Limiter) pendingCount(k string, now time.Time) int {
	if k == "" {
		return 0
	}
	if pe := l.pending[k]; pe != nil {
		return pe.count(now)
	}
	return 0
}

// budgetFull is accountFull, for a technical login by its address: the
// wrong passwords from there plus its binds in flight, without a limit from
// a known address; l.mu must be held.
func (p *Policy) budgetFull(acctKeys []string, ip, acct string, now time.Time) bool {
	if !p.isTechnical(acct) {
		return p.accountFull(acctKeys, acct, now)
	}
	if p.knownAddress(ip) {
		return false
	}
	lim := p.limit(ScopeApp)
	w := p.l.loginFails[ipWinKey(p.profile, ip)]
	if w != nil {
		w.prune(now, lim.window)
	}
	return lim.max > 0 && w.count(ScopeApp)+p.l.pendingCount(acctKeys[0], now) >= lim.max
}

// accountFull reports whether a counter of the account has no budget
// left for one more bind: the failures recorded plus the binds in flight
// reach it. acctKeys are the keys in flight of the scopes, in the order
// of scopes; l.mu must be held.
func (p *Policy) accountFull(acctKeys []string, acct string, now time.Time) bool {
	l := p.l
	for i, sc := range p.scopes() {
		lim := p.limit(sc)
		if lim.max <= 0 {
			continue
		}
		if (sc != ScopeDirectory || p.dirLock) && active(l.acctLocks, scopeKey(sc, p.profile, acct), now) {
			return true // locked since the check of the locks: the lock took the failures
		}
		w := l.acctFails[scopeKey(sc, p.profile, acct)]
		if w != nil {
			w.prune(now, lim.window)
		}
		if w.count(sc)+l.pendingCount(acctKeys[i], now) >= p.accountBudget(sc, acct, now) {
			return true
		}
	}
	return false
}

// addPending records one bind in flight under every key that is not
// empty; false, with nothing recorded for the key without room, when the
// table is full. l.mu must be held.
func (l *Limiter) addPending(keys []string, now time.Time) bool {
	for _, k := range keys {
		if k == "" {
			continue
		}
		pe := l.pending[k]
		if pe == nil {
			if len(l.pending) >= l.o.MaxEntries {
				for kk, pp := range l.pending {
					if pp.count(now) == 0 {
						delete(l.pending, kk)
					}
				}
				if len(l.pending) >= l.o.MaxEntries {
					return false
				}
			}
			pe = &pending{}
			l.pending[k] = pe
		}
		pe.ts = append(pe.ts, now)
	}
	return true
}

// release gives back the reservation of one bind; the caller holds no lock.
func (p *Policy) release(ip, acct, pwHash string, exempt bool) {
	acctKeys, pairKey, ipKey := p.pendingKeys(ip, acct, pwHash, exempt)
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range append(acctKeys, pairKey, ipKey) {
		l.dropPending(k)
	}
}

// dropPending gives back one bind in flight under the key k; l.mu must be
// held.
func (l *Limiter) dropPending(k string) {
	pe := l.pending[k]
	if k == "" || pe == nil || len(pe.ts) == 0 {
		return
	}
	pe.ts = pe.ts[1:]
	if len(pe.ts) == 0 {
		delete(l.pending, k)
	}
}

// accountBudget is the number of failures that locks acct in a scope now:
// the configured maximum, or one while the counter is on probation right
// after its lock expired (2 × lock_duration), so that an attacker who
// waits for the expiry cannot restart with a full budget inside the
// directory's lockout observation window. The caller holds mu.
func (p *Policy) accountBudget(scope, acct string, now time.Time) int {
	lim := p.limit(scope)
	if r, ok := p.l.relocks[scopeKey(scope, p.profile, acct)]; ok && now.Before(r.until.Add(2*lim.lock)) {
		return 1
	}
	return lim.max
}

// Rekey moves the reservation of an admitted bind from the presented
// account key to the resolved one (the directory learns the canonical
// account only after a lookup) and re-checks the lock and the negative
// cache under the resolved key. When it refuses, the reservation is
// released and the caller must not call PostBind.
func (p *Policy) Rekey(ip, from, to, pwHash string) Verdict {
	if !p.cfg.Enabled {
		return Verdict{Allowed: true}
	}
	f, t := normAccount(from), normAccount(to)
	if f == t || t == "" {
		return Verdict{Allowed: true}
	}
	exempt := p.Exempt(ip)
	now := p.l.now()
	p.release("", f, pwHash, exempt)
	refuse := func(v Verdict) Verdict {
		p.release(ip, "", "", exempt)
		return v
	}
	if p.lockdownBlocks(ip, t) {
		return refuse(p.refuse(ReasonLockdown, p.lockCode))
	}
	if !p.allowAccts[t] {
		if v, locked := p.accountLocked(t, now); locked {
			return refuse(v)
		}
	}
	if pwHash != "" && p.cfg.NegativeCacheTTL > 0 && p.negativeHit(t, pwHash, now) {
		return refuse(p.refuse(ReasonNegativeCache, ldap.LDAPResultInvalidCredentials))
	}
	if v, ok := p.reserve("", t, pwHash, exempt, now); !ok {
		return refuse(v)
	}
	return Verdict{Allowed: true}
}

// RekeyOrStay is Rekey for a bind of an auth = "local" profile, whose
// refusal must not tell that the presented name belongs to an account
// (SPEC §18.1). When the resolved account is locked, the pair is in its
// negative cache or its budget is taken by binds in flight, the
// reservation stays under the presented key and the verdict has Stay: the
// caller answers as for an unknown name of the same form and calls
// PostBind with the presented key, so the attempt is counted under the
// presented name and the address. A lockdown refuses as Rekey does.
func (p *Policy) RekeyOrStay(ip, from, to, pwHash string) Verdict {
	if !p.cfg.Enabled {
		return Verdict{Allowed: true}
	}
	f, t := normAccount(from), normAccount(to)
	if f == t || t == "" {
		return Verdict{Allowed: true}
	}
	exempt := p.Exempt(ip)
	now := p.l.now()
	if p.lockdownBlocks(ip, t) {
		p.release(ip, f, pwHash, exempt)
		return p.refuse(ReasonLockdown, p.lockCode)
	}
	stay := func(reason string) Verdict {
		return Verdict{Reason: reason, Code: ldap.LDAPResultInvalidCredentials, Stay: true}
	}
	if !p.allowAccts[t] {
		if v, locked := p.accountLocked(t, now); locked {
			st := stay(ReasonAccountLocked)
			st.Scope = v.Scope
			return st
		}
	}
	if pwHash != "" && p.cfg.NegativeCacheTTL > 0 && p.negativeHit(t, pwHash, now) {
		return stay(ReasonNegativeCache)
	}
	if v, ok := p.reserve("", t, pwHash, exempt, now); !ok {
		return stay(v.Reason)
	}
	p.release("", f, pwHash, exempt)
	return Verdict{Allowed: true}
}

func (p *Policy) take(key string, now time.Time, rps, burst int) bool {
	if rps <= 0 {
		return true
	}
	if burst <= 0 {
		burst = rps
	}
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.o.MaxEntries {
			// Make room by dropping the buckets idle the longest; a full
			// table must not switch the limit off.
			evictBatch(l.buckets, func(a, b *bucket) bool { return a.last.Before(b.last) })
		}
		b = &bucket{}
		l.buckets[key] = b
	}
	return b.take(now, rps, burst)
}

// Cacheable bind failure reasons: a retry with the same password cannot
// succeed, so the pair is remembered (SPEC §3.4 negative_cache_ttl). The
// same reasons are the ones counted against the account: the attempt
// reached the directory (or the mock) with a password. An unauthenticated
// bind (reason anonymous) never leaves ALDAP and an upstream outage
// (upstream_error) is not the account's fault, so neither locks it.
//
// A wrong 2FA code (totp_invalid, SPEC §19.1, §35.2) counts like a wrong
// password. A code used already (totp_replayed) counts towards the address
// only: an application that repeats a saved string must not lock the
// person, and a used code opens nothing whatever the password is.
var cacheableReasons = map[string]bool{"invalid_password": true, "unknown_account": true, "disabled": true, "locked_in_ad": true, "expired": true, "must_change": true, "not_member": true,
	"totp_invalid": true}

// Bind failures that are the service's, not the client's: a directory
// outage or refusal of the service account, an auth = "local" profile
// while the store is locked, its record unreadable or the records of its
// upstream moving to new keys, and a bind that found no free hash slot in
// time. They count against neither the address nor the account.
var serviceReasons = map[string]bool{"upstream_error": true, "service_refused": true, "store_locked": true, "store_error": true, "busy": true, "keys_moving": true,
	// The password was right and nobody guessed anything: behind the
	// address of an application, people who do not answer their requests
	// must not lock out the others. «This is not me» has a reason of its
	// own, which counts (SPEC §36.2).
	"approve_timeout": true, "approve_denied": true, "approve_busy": true, "approve_paused": true, "approve_canceled": true,
	reasonWindowClosed: true,
	// The right 2FA code of the 30 seconds before or after (SPEC §43.2).
	reasonNeighbor: true,
	// The application gets no data of people and answers everybody the same
	// (SPEC §47.5): no password was looked at.
	reasonRecipientClosed: true}

// reasonWindowClosed is the reason of a right password in an application
// whose sign-in the person had not opened (SPEC §36.5). It locks nobody,
// but it is answered as late as a wrong password: the time of the answer
// must not tell that the password was right.
const reasonWindowClosed = "approve_window_closed"

// reasonNeighbor is the reason of a right 2FA code of the 30 seconds before
// or after the current ones (SPEC §43.2). It locks nobody, but it is
// answered as late as a wrong code, for the same cause.
const reasonNeighbor = "totp_neighbor"

// reasonRecipientClosed is the reason of every bind in an application that
// gets no data of people, for its settings do not say where it keeps them
// (SPEC §47.5). It locks nobody, but it is answered as late as a wrong
// password: the answer must be the one of a person without access.
const reasonRecipientClosed = "recipient_closed"

// slowReasons are the reasons of serviceReasons that are answered as late as
// a wrong password.
var slowReasons = map[string]bool{reasonWindowClosed: true, reasonNeighbor: true, reasonRecipientClosed: true}

// ReasonNotMe is the reason a sign-in is recorded with when its person
// said «This is not me»: a failure of the address (SPEC §36.2). The
// password was right, so the account is not counted.
const ReasonNotMe = "approve_not_me"

// ReasonNoAnswer is the reason of a bind the directory did not answer. With
// Outcome.Directory the password was sent to it: the directory may have
// checked it and counted a wrong one, so it counts in ScopeDirectory. It
// counts against neither the address nor the account elsewhere (see
// serviceReasons).
const ReasonNoAnswer = "upstream_error"

// directoryReasons are the bind failures the directory counts towards its
// own lockout: a wrong password, an account the directory already locked
// and a password whose answer was lost (SPEC §38.1).
var directoryReasons = map[string]bool{"invalid_password": true, "locked_in_ad": true, ReasonNoAnswer: true}

// countsAccount reports whether a failure counts against the account in
// some scope.
func countsAccount(o Outcome) bool {
	return cacheableReasons[o.Reason] || o.Directory && o.Reason == ReasonNoAnswer
}

// PostBind records the outcome of a bind (Record without the directory
// mark).
func (p *Policy) PostBind(ip, account, pwHash string, ok bool, reason string, elapsed time.Duration) time.Duration {
	return p.Record(Outcome{IP: ip, Account: account, PwHash: pwHash, OK: ok, Reason: reason, Elapsed: elapsed})
}

// Record records the outcome of a bind and returns how long the answer
// must be delayed (progressive delay and constant-time failure). It
// releases the reservation of PreBind (or Rekey), after the failure was
// counted so that no bind slips in between; it must be called exactly once
// per admitted bind.
func (p *Policy) Record(o Outcome) time.Duration {
	if !p.cfg.Enabled {
		return 0
	}
	acct := normAccount(o.Account)
	if !o.Released {
		defer p.release(o.IP, acct, o.PwHash, p.Exempt(o.IP))
	}
	if o.OK {
		p.recordSuccess(o, acct)
		return 0
	}
	now := p.l.now()
	f := p.recordFailure(o, acct, now)
	if f.ip >= p.cfg.IP.MaxFailures && p.cfg.IP.MaxFailures > 0 {
		p.l.lock(lockReq{target: TargetIP, scope: ScopeApp, key: o.IP, until: now.Add(p.cfg.IP.LockDuration.D()), source: SourceRatelimit, failures: f.ip, profile: p.profile})
	}
	if lim := p.limit(ScopeApp); lim.max > 0 && f.login >= lim.max {
		p.l.lock(lockReq{target: TargetIP, scope: ScopeApp, key: o.IP, until: now.Add(p.cfg.IP.LockDuration.D()), source: SourceRatelimit, failures: f.login, profile: p.profile})
	}
	for _, sc := range p.scopes() {
		n, counted := f.acct[sc]
		if !counted || p.limit(sc).max <= 0 || n < f.budget[sc] {
			continue
		}
		prof := ""
		if sc == ScopeApp {
			prof = p.profile
		}
		p.l.lock(lockReq{target: TargetAccount, scope: sc, profile: prof, key: acct, until: now.Add(p.accountLockDuration(sc, acct, now)), source: SourceRatelimit, failures: n})
	}
	return p.failureDelay(f.delayN, f.p95, o)
}

// Release gives back the reservation of an admitted bind before its
// outcome is known: its password was checked and it waits for a person
// (SPEC §36.1), which must not hold back other sign-ins. Its outcome is
// recorded with Outcome.Released.
func (p *Policy) Release(ip, account, pwHash string) {
	if !p.cfg.Enabled {
		return
	}
	p.release(ip, normAccount(account), pwHash, p.Exempt(ip))
}

// accountLockDuration doubles the configured lock of a scope for every
// lock of the account in it within relockMemory (capped at
// maxLockDuration) and records it.
func (p *Policy) accountLockDuration(scope, acct string, now time.Time) time.Duration {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	d := p.limit(scope).lock
	id := scopeKey(scope, p.profile, acct)
	r, ok := l.relocks[id]
	if ok && now.After(r.until.Add(relockMemory)) {
		r, ok = relock{}, false
	}
	if !ok && len(l.relocks) >= l.o.MaxEntries {
		evictBatch(l.relocks, func(a, b relock) bool { return a.until.Before(b.until) })
	}
	for i := 0; i < r.n && d < maxLockDuration; i++ {
		d *= 2
	}
	if d > maxLockDuration {
		d = maxLockDuration
	}
	r.n++
	r.until = now.Add(d)
	l.relocks[id] = r
	return d
}

// recordSuccess keeps the latency sample and clears the counters of the
// source and of the account in this application. The counters of all
// applications and of the directory are not cleared by a success: their
// failures expire with their window (SPEC §38.1). A password the directory
// accepted ends the slow run only: the directory starts its own count again.
func (p *Policy) recordSuccess(o Outcome, acct string) {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lat.add(o.Elapsed)
	delete(l.delays, o.IP)
	switch {
	case acct == "":
	case p.isTechnical(acct):
		delete(l.loginFails, ipWinKey(p.profile, o.IP))
	default:
		delete(l.acctFails, scopeKey(ScopeApp, p.profile, acct))
		if w := l.acctFails[scopeKey(ScopeDirectory, p.profile, acct)]; w != nil && o.Directory {
			w.run = 0
		}
	}
}

// failureCounts are what recordFailure returns: the address count, the
// wrong passwords of the technical login from the address, the count per
// account scope that counted the failure and the budget of each
// scope in force before it.
type failureCounts struct {
	ip, login, delayN int
	p95               time.Duration
	acct              map[string]int
	budget            map[string]int
}

// recordFailure updates the failure windows, the progressive-delay counter
// and the negative cache; it returns the counts the caller locks on.
func (p *Policy) recordFailure(o Outcome, acct string, now time.Time) failureCounts {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	f := failureCounts{acct: map[string]int{}, budget: map[string]int{}}
	ip, reason := o.IP, o.Reason
	if ip != "" && !p.Exempt(ip) && (!serviceReasons[reason] || slowReasons[reason]) {
		if !slowReasons[reason] {
			f.ip = addDistinct(l.ipFails, ipWinKey(p.profile, ip), acct, now, p.cfg.IP.Window.D(), l.o.MaxEntries)
		}
		if len(l.delays) >= l.o.MaxEntries {
			if _, ok := l.delays[ip]; !ok {
				evictBatch(l.delays, func(int, int) bool { return true })
			}
		}
		l.delays[ip]++
		f.delayN = l.delays[ip]
	}
	if acct != "" && !p.allowAccts[acct] && countsAccount(o) {
		if p.isTechnical(acct) {
			f.login = p.countLogin(ip, now)
		} else {
			p.countAccount(o, acct, now, &f)
		}
	}
	if acct != "" && o.PwHash != "" && !o.Forget && cacheableReasons[reason] && p.cfg.NegativeCacheTTL > 0 {
		if len(l.negative) >= l.o.MaxEntries {
			evictBatch(l.negative, func(a, b time.Time) bool { return a.Before(b) })
		}
		l.negative[p.negKey(acct, o.PwHash)] = now.Add(p.cfg.NegativeCacheTTL.D())
	}
	f.p95 = l.lat.p95()
	return f
}

// countLogin records a wrong password of the technical login by its
// address, unless that address stays open. l.mu must be held.
func (p *Policy) countLogin(ip string, now time.Time) int {
	if ip == "" || p.Exempt(ip) || p.knownAddress(ip) {
		return 0
	}
	return addFailure(p.l.loginFails, ipWinKey(p.profile, ip), ScopeApp, now, p.limit(ScopeApp).window, p.l.o.MaxEntries)
}

// countAccount records the failure of the account in every scope that
// counts it: the directory counts only a wrong password the directory
// checked. l.mu must be held.
func (p *Policy) countAccount(o Outcome, acct string, now time.Time, f *failureCounts) {
	l := p.l
	var scopes []string
	for _, sc := range p.scopes() {
		if sc == ScopeDirectory && (!o.Directory || !directoryReasons[o.Reason]) || sc != ScopeDirectory && !cacheableReasons[o.Reason] {
			continue
		}
		scopes = append(scopes, sc)
	}
	l.roomFor(scopes, p.profile, acct)
	for _, sc := range scopes {
		f.budget[sc] = p.accountBudget(sc, acct, now)
		f.acct[sc] = addFailure(l.acctFails, scopeKey(sc, p.profile, acct), sc, now, p.limit(sc).window, l.o.MaxEntries)
	}
}

// roomFor makes room for every new window of one failure first: a window
// just created must not be the one evicted for the next. l.mu must be held.
func (l *Limiter) roomFor(scopes []string, profile, acct string) {
	fresh := 0
	for _, sc := range scopes {
		if l.acctFails[scopeKey(sc, profile, acct)] == nil {
			fresh++
		}
	}
	for len(l.acctFails) > 0 && len(l.acctFails)+fresh > l.o.MaxEntries {
		evictBatch(l.acctFails, func(a, b *window) bool { return windowLast(a).Before(windowLast(b)) })
	}
}

// addFailure records one failure in the window of key and returns what its
// scope locks on. A full table drops the windows idle the longest instead
// of forgetting the new failure.
func addFailure(m map[string]*window, key, scope string, now time.Time, span time.Duration, maxEntries int) int {
	w := m[key]
	if w == nil {
		if len(m) >= maxEntries {
			evictBatch(m, func(a, b *window) bool { return windowLast(a).Before(windowLast(b)) })
		}
		w = &window{}
		m[key] = w
	}
	w.add(now, span)
	return w.count(scope)
}

// failureDelay combines the progressive delay with the constant-time pad: the
// answer comes a pause after the usual time of a refusal, not after the time
// this one took, which tells a known name from an unknown one, and not before
// the p95 of the successful binds. The pause itself is never shorter.
func (p *Policy) failureDelay(delayN int, p95 time.Duration, o Outcome) time.Duration {
	var wait time.Duration
	if delayN > 0 && p.cfg.Delay.Base > 0 {
		wait = p.cfg.Delay.Base.D() << uint(min(delayN-1, 20))
		if wait > p.cfg.Delay.Max.D() || wait <= 0 {
			wait = p.cfg.Delay.Max.D()
		}
	}
	if p.cfg.ConstantTimeBindFail {
		wait = max(wait, max(o.Usual+wait, p95)-o.Elapsed)
	}
	return wait
}

// Failures returns the current failure counts of an IP and of an account
// in this application.
func (p *Policy) Failures(ip, account string) (ipCount, acctCount int) {
	return p.FailuresIn(ScopeApp, ip, account)
}

// FailuresIn returns the current failure counts of an IP (the distinct
// accounts that failed from it in this application) and of an account
// in a scope.
func (p *Policy) FailuresIn(scope, ip, account string) (ipCount, acctCount int) {
	now := p.l.now()
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	if d := p.l.ipFails[ipWinKey(p.profile, ip)]; d != nil {
		d.prune(now, p.cfg.IP.Window.D())
		ipCount = len(d.last)
	}
	if w := p.l.acctFails[scopeKey(scope, p.profile, normAccount(account))]; w != nil {
		w.prune(now, p.limit(scope).window)
		acctCount = w.count(scope)
	}
	return ipCount, acctCount
}

// PreSearch decides whether a search may proceed; account is the bound
// name (empty for anonymous).
func (p *Policy) PreSearch(ip, account string) Verdict {
	if !p.cfg.Enabled {
		return Verdict{Allowed: true}
	}
	now := p.l.now()
	if p.lockdownBlocks(ip, account) {
		return p.refuse(ReasonLockdown, ldap.LDAPResultUnwillingToPerform)
	}
	if p.Exempt(ip) {
		return Verdict{Allowed: true}
	}
	if sc, _, locked := p.ipLocked(ip, now); locked {
		v := p.refuse(ReasonIPLocked, ldap.LDAPResultUnwillingToPerform)
		v.Scope = sc
		return v
	}
	if ip != "" && !p.take("search:"+ip, now, p.cfg.IP.SearchRPS, p.cfg.IP.SearchBurst) {
		return p.refuse(ReasonRateLimited, ldap.LDAPResultBusy)
	}
	if v, ok := p.tarpit(ip); ok {
		if !v.Allowed {
			v.Code = ldap.LDAPResultUnwillingToPerform
		}
		return v
	}
	return Verdict{Allowed: true}
}

// LockResponse returns the configured LDAP code for locked clients.
func (p *Policy) LockResponse() int { return p.lockCode }

// HashPassword delegates to the shared limiter.
func (p *Policy) HashPassword(password []byte) string { return p.l.HashPassword(password) }

// LockIP delegates to the shared limiter (vdir.Guard).
func (p *Policy) LockIP(ip string, until time.Time, source string) { p.l.LockIP(ip, until, source) }

// IPLocked reports whether an address is locked in this application or
// everywhere (vdir.Guard).
func (p *Policy) IPLocked(ip string, now time.Time) (time.Time, bool) {
	_, until, ok := p.ipLocked(ip, now)
	return until, ok
}

// ipLocked returns the lock that closes this application to an address:
// one everywhere (by hand or a trap) or one of this application's
// counter (SPEC §38.2).
func (p *Policy) ipLocked(ip string, now time.Time) (scope string, until time.Time, ok bool) {
	if ip == "" {
		return "", time.Time{}, false
	}
	if e, ok := p.l.lockedEntry(p.l.ipLocks, TargetIP, scopeKey(ScopeAll, "", ip), now); ok {
		return ScopeAll, e.until, true
	}
	if e, ok := p.l.lockedEntry(p.l.ipLocks, TargetIP, scopeKey(ScopeApp, p.profile, ip), now); ok {
		return ScopeApp, e.until, true
	}
	return "", time.Time{}, false
}
