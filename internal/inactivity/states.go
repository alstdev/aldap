package inactivity

// This file: where the accounts stand (SPEC §34.3): the locks set and
// the locks that come within the warning period, for the warnings of the
// user page, the console and the API.

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// State is where an account stands under one rule; Profile is empty for
// the account. A locked account has Date when it was locked (zero for a
// lock read while the store was locked); otherwise Date is when it locks.
type State struct {
	Key, Name, Profile string
	Locked             bool
	Date               time.Time
}

// On reports whether a rule is in force.
func (t *Tracker) On() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.limits.any()
}

// LockIndex returns the locks by account key: "" for the whole account,
// else the profiles whose access was taken away.
func (t *Tracker) LockIndex() map[string][]string {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := map[string][]string{}
	for k := range t.locks {
		key, profile := splitLock(k)
		out[key] = append(out[key], profile)
	}
	for _, p := range out {
		slices.Sort(p)
	}
	return out
}

// LocksOf returns the locks of the account key with their dates, the
// account before its applications.
func (t *Tracker) LocksOf(key string) []State {
	if t == nil || key == "" {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []State
	for k, l := range t.locks {
		if kk, p := splitLock(k); kk == key {
			out = append(out, State{Key: key, Profile: p, Locked: true, Date: l.At})
		}
	}
	slices.SortFunc(out, func(x, y State) int { return strings.Compare(x.Profile, y.Profile) })
	return out
}

// BindsOf returns the last bind of the account key in each application the
// records name, keyed by profile (SPEC §27.3).
func (t *Tracker) BindsOf(key string) (map[string]time.Time, error) {
	if t == nil || key == "" {
		return nil, nil
	}
	r, err := t.read()
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for k, at := range r.binds {
		if profile, ok := strings.CutSuffix(strings.TrimPrefix(k, prefixBind), "/"+key); ok {
			out[profile] = at
		}
	}
	return out, nil
}

// splitLock returns the account key and the profile of a lock record key.
func splitLock(k string) (key, profile string) {
	if rest, ok := strings.CutPrefix(k, prefixLockAccount); ok {
		return rest, ""
	}
	rest := strings.TrimPrefix(k, prefixLockApp)
	i := strings.LastIndexByte(rest, '/')
	return rest[i+1:], rest[:max(i, 0)]
}

// ByWarning asks States for the locks that come within the warning period
// of their rule.
const ByWarning time.Duration = -1

// States returns where the accounts stand: every lock of an account of
// accounts, and the locks that come within horizon from now, or with
// ByWarning within the warning period of their rule (none with the
// warning "off"). Accounts locked whole have no coming lock of an
// application; exempt accounts have none at all. The order is the key,
// then the account before its applications.
func (t *Tracker) States(accounts []Account, horizon time.Duration) ([]State, error) {
	if t == nil {
		return nil, nil
	}
	t.mu.RLock()
	l := Limits{Account: t.limits.Account, Apps: maps.Clone(t.limits.Apps)}
	t.mu.RUnlock()
	r, err := t.read()
	if err != nil {
		return nil, err
	}
	now := t.now().UTC()
	anyBind := lastBinds(r.binds)
	var out []State
	for _, a := range accounts {
		if a.Key == "" || a.Exempt {
			continue
		}
		out = append(out, r.states(a, l, anyBind, now, horizon)...)
	}
	slices.SortStableFunc(out, func(x, y State) int {
		if c := strings.Compare(x.Key, y.Key); c != 0 {
			return c
		}
		return strings.Compare(x.Profile, y.Profile)
	})
	return out, nil
}

// states returns where the account a stands.
func (r records) states(a Account, l Limits, anyBind map[string]time.Time, now time.Time, horizon time.Duration) []State {
	var out []State
	if lock, ok := r.locks[lockKey(a.Key, "")]; ok {
		out = append(out, State{Key: a.Key, Name: a.Name, Locked: true, Date: lock.At})
	} else if rec, ok := r.limits[keyLimitAccount]; ok && l.Account.After > 0 {
		last := a.Last
		if b := anyBind[a.Key]; b.After(last) {
			last = b
		}
		if at, ok := coming(r, prefixStartAccount+a.Key, last, l.Account, rec, now, horizon); ok {
			out = append(out, State{Key: a.Key, Name: a.Name, Date: at})
		}
	}
	whole := len(out) > 0 && out[0].Locked
	for _, p := range a.Profiles {
		if lock, ok := r.locks[lockKey(a.Key, p)]; ok {
			out = append(out, State{Key: a.Key, Name: a.Name, Profile: p, Locked: true, Date: lock.At})
			continue
		}
		rule := l.Apps[p]
		rec, ok := r.limits[prefixLimitApp+p]
		if whole || !ok || rule.After <= 0 {
			continue
		}
		if at, ok := coming(r, prefixStartApp+p+"/"+a.Key, r.binds[prefixBind+p+"/"+a.Key], rule, rec, now, horizon); ok {
			out = append(out, State{Key: a.Key, Name: a.Name, Profile: p, Date: at})
		}
	}
	return out
}

// coming returns when a lock comes, if it comes within horizon (ByWarning:
// the warning period of rule); a lock already due locks at the next pass
// (now).
func coming(r records, startKey string, last time.Time, rule Rule, rec limitRecord, now time.Time, horizon time.Duration) (time.Time, bool) {
	if horizon == ByWarning {
		horizon = rule.Warning
		if horizon <= 0 {
			return time.Time{}, false
		}
	}
	at, _, _ := r.due(startKey, last, rule, rec, now)
	if at.Sub(now) > horizon {
		return time.Time{}, false
	}
	if at.Before(now) {
		at = now
	}
	return at, true
}
