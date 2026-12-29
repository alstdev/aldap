package webapi

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// CounterStore keeps the sign-in counters across restarts (the store,
// SPEC §20.2). Without one, and while the store is locked, the counters
// live in memory only.
type CounterStore interface {
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	// DeleteMany removes keys in one write; missing keys are skipped. The
	// sweep after a flood of names is one write, not one per counter.
	DeleteMany(bucket string, keys []string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
	// MAC names a record: the store shows no typed name or address, they
	// are only in the sealed value.
	MAC(label string, parts ...[]byte) ([]byte, error)
}

// macLabelCounter labels the record names of the counters in the store.
const macLabelCounter = "web-counter"

// Targets of a sign-in limit (the target of web_blocked).
const (
	TargetIP      = "ip"
	TargetAccount = "account"
)

// maxCounters bounds the counter table; names and addresses come from
// outside, so a flood of new ones must not grow it without end.
const maxCounters = 100000

// maxNameLen bounds an account name taken from a sign-in form.
const maxNameLen = 256

// limit is one sign-in limit: max failures within window lock the target
// for lock.
type limit struct {
	max    int
	window time.Duration
	lock   time.Duration
}

// counter is the state of one target. The JSON form is what the store keeps.
type counter struct {
	// Key is the address or the account name as counted.
	Key      string    `json:"key"`
	Target   string    `json:"target"`
	App      string    `json:"app"`
	Failures int       `json:"failures"`
	First    time.Time `json:"first"`
	Until    time.Time `json:"until,omitzero"`
	// Names are the distinct names that failed from an address: the
	// counter of an address counts different accounts (SPEC §38.2).
	Names []string `json:"names,omitempty"`
	// pending counts the attempts that passed begin and have not ended:
	// they count against the limit until their outcome is known.
	pending int
}

// Block describes a target that a failed sign-in has just locked.
type Block struct {
	App    string
	Target string
	Key    string
	Until  time.Time
}

// counters count failed sign-ins per address and per account, apart from
// the LDAP limits: nothing here locks a bind (SPEC §20.2).
type counters struct {
	bucket string
	log    *slog.Logger

	mu     sync.Mutex
	m      map[string]*counter
	store  CounterStore
	loaded bool
	// fullLogged is when the full table was last reported.
	fullLogged time.Time
}

func newCounters(bucket string, st CounterStore, log *slog.Logger) *counters {
	return &counters{bucket: bucket, store: st, log: log, m: map[string]*counter{}}
}

func counterID(app, target, key string) string { return app + "/" + target + "/" + key }

// normalizeName folds an account name for counting: the limits must not
// be dodged by a change of case or by spaces around the name.
func normalizeName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if len(name) > maxNameLen {
		name = name[:maxNameLen]
	}
	return name
}

// load reads the stored counters once the store can be read. A record in
// memory wins when it is the stricter one.
func (c *counters) loadLocked() {
	if c.loaded || c.store == nil {
		return
	}
	type stored struct {
		key string
		r   *counter
	}
	var read []stored
	err := c.store.ForEach(c.bucket, func(key string, value []byte) error {
		if r, ok := parseCounter(value); ok {
			read = append(read, stored{key, r})
		}
		return nil // a record of another shape is skipped, not trusted
	})
	if err != nil {
		return // locked or unreadable: counted in memory, tried again later
	}
	var plain []string
	for _, rec := range read {
		id := counterID(rec.r.App, rec.r.Target, rec.r.Key)
		rk, ok := c.recordKey(id)
		if !ok {
			return
		}
		if rec.key != rk {
			// Kept under its plain id by an older version: it moves to
			// the name of its MAC.
			plain = append(plain, rec.key)
		}
		if cur, known := c.m[id]; !known || rec.r.Until.After(cur.Until) || rec.r.Failures > cur.Failures {
			c.m[id] = rec.r
		}
	}
	if len(plain) > 0 && c.store.DeleteMany(c.bucket, plain) != nil {
		return
	}
	c.loaded = true
	for id, r := range c.m {
		c.saveLocked(id, r)
	}
}

// recordKey is the name of the stored record of a counter: a MAC of its
// id, so a copy of the store shows no name or address.
func (c *counters) recordKey(id string) (string, bool) {
	m, err := c.store.MAC(macLabelCounter, []byte(id))
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(m), true
}

func parseCounter(value []byte) (*counter, bool) {
	var r counter
	if err := json.Unmarshal(value, &r); err != nil {
		return nil, false
	}
	return &r, r.App != "" && r.Key != "" && (r.Target == TargetIP || r.Target == TargetAccount)
}

func (c *counters) saveLocked(id string, r *counter) {
	if c.store == nil || !c.loaded {
		return
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	rk, ok := c.recordKey(id)
	if !ok || c.store.Put(c.bucket, rk, b) != nil {
		c.loaded = false // the store went away: memory goes on, the load repeats
	}
}

func (c *counters) deleteLocked(id string) {
	delete(c.m, id)
	if c.store != nil && c.loaded {
		if rk, ok := c.recordKey(id); !ok || c.store.Delete(c.bucket, rk) != nil {
			c.loaded = false
		}
	}
}

// live returns the counter of id, dropping one whose window and lock have
// passed.
func (c *counters) liveLocked(id string, l limit, now time.Time) *counter {
	r, ok := c.m[id]
	if !ok {
		return nil
	}
	if ahead := r.First.Sub(now); ahead > 0 {
		// It was stored before the clock was put back. Its window and its
		// lock are counted from now on, the lock as long as it was: else it
		// would hold until that time comes again.
		r.First = now
		if !r.Until.IsZero() {
			r.Until = r.Until.Add(-ahead)
		}
	}
	if expired(r, l, now) {
		c.deleteLocked(id)
		return nil
	}
	return r
}

// expired reports whether a counter can no longer lock: its lock ended, or
// its window passed without a lock.
func expired(r *counter, l limit, now time.Time) bool {
	if now.Before(r.Until) || r.pending > 0 {
		return false
	}
	return !r.Until.IsZero() || now.Sub(r.First) >= l.window
}

// ipKey is the counted form of a client address. An IPv6 address counts
// for its /64, the smallest network an end site is given (RFC 6177): a
// client that changes the rest of its address stays one target. An IPv4
// address counts as itself.
func ipKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ip
	}
	p, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// attemptTarget is one target an attempt counts against.
type attemptTarget struct {
	id, target, key string
	l               limit
}

// begin starts a checked attempt of the address and the account. It
// refuses (false) when either is locked, or when its failures and the
// attempts already in progress reach the limit: a burst sent at once is
// held to the limit like attempts sent one by one (Stage 25e E-4, the
// class of Stage 14 A5-1). The returned function ends the attempt; call it
// once the failure, if any, was counted. It is safe to call more than
// once.
func (c *counters) begin(app, ip, account string, lim limits, now time.Time) (end func(), ok bool) {
	ipk := ipKey(ip)
	targets := []attemptTarget{{counterID(app, TargetIP, ipk), TargetIP, ipk, lim.ip}}
	if account != "" {
		targets = append(targets, attemptTarget{counterID(app, TargetAccount, account), TargetAccount, account, lim.account})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	for _, t := range targets {
		if r := c.liveLocked(t.id, t.l, now); r != nil && (now.Before(r.Until) || r.Failures+r.pending >= t.l.max) {
			return func() {}, false
		}
	}
	for _, t := range targets {
		r := c.liveLocked(t.id, t.l, now)
		if r == nil {
			if len(c.m) >= maxCounters {
				c.makeRoomLocked(lim, now)
			}
			r = &counter{Key: t.key, Target: t.target, App: app, First: now}
			c.m[t.id] = r
		}
		r.pending++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			for _, t := range targets {
				if r := c.m[t.id]; r != nil && r.pending > 0 {
					r.pending--
				}
			}
		})
	}, true
}

// blocked reports whether the address or the account is locked now.
func (c *counters) blocked(app, ip, account string, lim limits, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	if r := c.liveLocked(counterID(app, TargetIP, ipKey(ip)), lim.ip, now); r != nil && now.Before(r.Until) {
		return true
	}
	if account == "" {
		return false
	}
	r := c.liveLocked(counterID(app, TargetAccount, account), lim.account, now)
	return r != nil && now.Before(r.Until)
}

// fail counts one failed sign-in for the address and the account and
// returns the targets it locked.
func (c *counters) fail(app, ip, account string, lim limits, now time.Time) []Block {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	var out []Block
	if b, ok := c.failLocked(app, TargetIP, ipKey(ip), account, lim, now); ok {
		out = append(out, b)
	}
	if account != "" {
		if b, ok := c.failLocked(app, TargetAccount, account, "", lim, now); ok {
			out = append(out, b)
		}
	}
	return out
}

// failLocked counts a failure of a target; name is the account that
// failed from an address: an address counts each account once.
func (c *counters) failLocked(app, target, key, name string, lim limits, now time.Time) (Block, bool) {
	l := lim.of(target)
	id := counterID(app, target, key)
	r := c.liveLocked(id, l, now)
	if r == nil {
		if len(c.m) >= maxCounters {
			c.makeRoomLocked(lim, now)
		}
		r = &counter{Key: key, Target: target, App: app, First: now}
		c.m[id] = r
	}
	if now.Before(r.Until) {
		return Block{}, false
	}
	if target == TargetIP {
		if slices.Contains(r.Names, name) {
			return Block{}, false
		}
		r.Names = append(r.Names, name)
	}
	r.Failures++
	locked := r.Failures >= l.max
	if locked {
		r.Until = now.Add(l.lock)
	}
	c.saveLocked(id, r)
	if !locked {
		return Block{}, false
	}
	return Block{App: app, Target: target, Key: key, Until: r.Until}, true
}

// succeed forgets the failures of an account after a sign-in. The address
// keeps its count: one good sign-in must not reset a scan of other names.
// Attempts of the account still in progress keep counting until they end.
func (c *counters) succeed(app, account string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := counterID(app, TargetAccount, account)
	r := c.m[id]
	if r == nil {
		return
	}
	c.deleteLocked(id)
	if r.pending > 0 {
		c.m[id] = &counter{Key: r.Key, Target: r.Target, App: r.App, First: r.First, pending: r.pending}
	}
}

// makeRoomLocked frees room in a full table: first the counters that can
// no longer lock, then about one percent of the rest, those least worth
// keeping first. A full table never stops counting: that would switch the
// limits off for every new address and account, and a flood of invented
// names from the internet would fill it (Stage 14 A5-4, Stage 25e E-1).
func (c *counters) makeRoomLocked(lim limits, now time.Time) {
	gone := c.dropExpiredLocked(lim, now)
	if len(c.m) >= maxCounters {
		if now.Sub(c.fullLogged) >= time.Minute {
			c.fullLogged = now
			c.log.Warn("web sign-in counters are full, the ones least worth keeping are dropped", "max", maxCounters)
		}
		gone = append(gone, c.evictLocked()...)
	}
	c.forgetLocked(gone)
}

// dropExpiredLocked removes the counters that can no longer lock from
// memory and returns their ids.
func (c *counters) dropExpiredLocked(lim limits, now time.Time) []string {
	var gone []string
	for id, r := range c.m {
		if expired(r, lim.of(r.Target), now) {
			delete(c.m, id)
			gone = append(gone, id)
		}
	}
	return gone
}

// evictLocked removes the counters least worth keeping until the table is
// one percent below its bound and returns their ids. A count goes before a
// lock; among counts, fewer failures first and then the oldest, so that a
// flood of new names, one failure each, cannot push out the failures
// already counted for an account; among locks, the one that ends first.
func (c *counters) evictLocked() []string {
	n := len(c.m) - maxCounters + maxCounters/100
	if n < 1 {
		n = 1
	}
	type entry struct {
		id string
		r  *counter
	}
	all := make([]entry, 0, len(c.m))
	for id, r := range c.m {
		if r.pending == 0 { // an attempt in progress keeps its counter
			all = append(all, entry{id, r})
		}
	}
	sort.Slice(all, func(i, j int) bool { return lessWorth(all[i].r, all[j].r) })
	if n > len(all) {
		n = len(all)
	}
	gone := make([]string, 0, n)
	for _, e := range all[:n] {
		delete(c.m, e.id)
		gone = append(gone, e.id)
	}
	return gone
}

// lessWorth reports whether a is less worth keeping than b. Expired
// counters are gone before this is asked, so a set Until is a lock.
func lessWorth(a, b *counter) bool {
	al, bl := !a.Until.IsZero(), !b.Until.IsZero()
	switch {
	case al != bl:
		return !al
	case al:
		return a.Until.Before(b.Until)
	case a.Failures != b.Failures:
		return a.Failures < b.Failures
	default:
		return a.First.Before(b.First)
	}
}

// forgetLocked removes the stored records of ids in one write.
func (c *counters) forgetLocked(ids []string) {
	if len(ids) == 0 || c.store == nil || !c.loaded {
		return
	}
	keys := make([]string, 0, len(ids))
	for _, id := range ids {
		rk, ok := c.recordKey(id)
		if !ok {
			c.loaded = false
			return
		}
		keys = append(keys, rk)
	}
	if err := c.store.DeleteMany(c.bucket, keys); err != nil {
		c.loaded = false // the store went away: memory goes on, the load repeats
	}
}

// sweep drops expired counters.
func (c *counters) sweep(lim limits, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	c.forgetLocked(c.dropExpiredLocked(lim, now))
}

// limits are the sign-in limits of the web applications.
type limits struct {
	ip      limit
	account limit
}

// of returns the limit of a target.
func (lim limits) of(target string) limit {
	if target == TargetIP {
		return lim.ip
	}
	return lim.account
}

// forgetAccount drops the counters of the account names in every web
// application: the sign-in counters go with the other secrets of an
// account that lost its access (SPEC §27.5). It returns how many it
// dropped.
func (c *counters) forgetAccount(names ...string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	want := map[string]bool{}
	for _, n := range names {
		if n = normalizeName(n); n != "" {
			want[n] = true
		}
	}
	var ids []string
	for id, r := range c.m {
		if r.Target == TargetAccount && want[r.Key] && r.pending == 0 {
			ids = append(ids, id)
		}
		if r.Target == TargetIP {
			// The address keeps its count, not the names.
			if n := slices.DeleteFunc(slices.Clone(r.Names), func(s string) bool { return want[s] }); len(n) != len(r.Names) {
				r.Names = n
				c.saveLocked(id, r)
			}
		}
	}
	for _, id := range ids {
		c.deleteLocked(id)
	}
	return len(ids)
}
