package webapi

import (
	"encoding/json"
	"log/slog"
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
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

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
	full   bool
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
	err := c.store.ForEach(c.bucket, func(key string, value []byte) error {
		r, ok := parseCounter(value)
		if !ok {
			return nil // a record of another shape is skipped, not trusted
		}
		if cur, known := c.m[key]; !known || r.Until.After(cur.Until) || r.Failures > cur.Failures {
			c.m[key] = r
		}
		return nil
	})
	if err != nil {
		return // locked or unreadable: counted in memory, tried again later
	}
	c.loaded = true
	for key, r := range c.m {
		c.saveLocked(key, r)
	}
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
	if err := c.store.Put(c.bucket, id, b); err != nil {
		c.loaded = false // the store went away: memory goes on, the load repeats
	}
}

func (c *counters) deleteLocked(id string) {
	delete(c.m, id)
	if c.store != nil && c.loaded {
		if err := c.store.Delete(c.bucket, id); err != nil {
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
	if now.Before(r.Until) {
		return r
	}
	if !r.Until.IsZero() || now.Sub(r.First) >= l.window {
		c.deleteLocked(id)
		return nil
	}
	return r
}

// blocked reports whether the address or the account is locked now.
func (c *counters) blocked(app, ip, account string, lim limits, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	if r := c.liveLocked(counterID(app, TargetIP, ip), lim.ip, now); r != nil && now.Before(r.Until) {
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
	if b, ok := c.failLocked(app, TargetIP, ip, lim.ip, now); ok {
		out = append(out, b)
	}
	if account != "" {
		if b, ok := c.failLocked(app, TargetAccount, account, lim.account, now); ok {
			out = append(out, b)
		}
	}
	return out
}

func (c *counters) failLocked(app, target, key string, l limit, now time.Time) (Block, bool) {
	id := counterID(app, target, key)
	r := c.liveLocked(id, l, now)
	if r == nil {
		if len(c.m) >= maxCounters {
			c.pruneLocked(now)
		}
		if len(c.m) >= maxCounters {
			if !c.full {
				c.full = true
				c.log.Warn("web sign-in counters are full, new targets are not counted until old ones expire", "max", maxCounters)
			}
			return Block{}, false
		}
		c.full = false
		r = &counter{Key: key, Target: target, App: app, First: now}
		c.m[id] = r
	}
	if now.Before(r.Until) {
		return Block{}, false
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
func (c *counters) succeed(app, account string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id := counterID(app, TargetAccount, account); c.m[id] != nil {
		c.deleteLocked(id)
	}
}

// pruneLocked drops the counters that can no longer lock: an expired lock
// or a window that passed. The windows of both targets are bounded by the
// longest one known to the record itself, so the check uses its own lock.
func (c *counters) pruneLocked(now time.Time) {
	for id, r := range c.m {
		if !r.Until.IsZero() && !now.Before(r.Until) {
			c.deleteLocked(id)
		}
	}
}

// sweep drops expired counters.
func (c *counters) sweep(lim limits, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadLocked()
	for id, r := range c.m {
		l := lim.account
		if r.Target == TargetIP {
			l = lim.ip
		}
		c.liveLocked(id, l, now)
	}
}

// limits are the sign-in limits of the web applications.
type limits struct {
	ip      limit
	account limit
}
