package dirstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

// maxLogins bounds the names kept of one account; the oldest go first.
const maxLogins = 50

// login is a name an account signs in with and when the account got it.
type login struct {
	Name  string    `json:"n"`
	Since time.Time `json:"t"`
	// now: the account had it when it was last noted (not stored).
	now bool
}

// loginRecord is the stored record of an account.
type loginRecord struct {
	Names []login `json:"names"`
}

// accountLogins are the names of an account; noted: Note saw it since the
// record was read.
type accountLogins struct {
	names []login
	noted bool
}

// Logins remembers the names the accounts of the directory had, keyed by
// account key: a sign-in under a former name still belongs to its account
// (SPEC §38.5). It is safe for concurrent use.
type Logins struct {
	st  *store.Store
	now func() time.Time

	// writing lets one change of the records go at a time; mu guards the
	// names in memory, so a sign-in never waits for the store.
	writing sync.Mutex
	mu      sync.RWMutex
	loaded  bool
	byKey   map[string]*accountLogins
	byName  map[string][]string
}

// NewLogins returns the names kept in st; now is the clock (nil: time.Now).
func NewLogins(st *store.Store, now func() time.Time) *Logins {
	if now == nil {
		now = time.Now
	}
	return &Logins{st: st, now: now}
}

// loginName is the form names are compared in: a DN canonical, all without
// case.
func loginName(name string) string {
	name = strings.TrimSpace(name)
	if strings.Contains(name, "=") {
		if dn, err := ldapfilter.ParseDN(name); err == nil {
			name = dn.Canonical()
		}
	}
	return strings.ToLower(name)
}

// Load reads the records: once the store is unlocked, and again after they
// moved to other keys.
func (l *Logins) Load() error {
	l.writing.Lock()
	defer l.writing.Unlock()
	return l.load()
}

// load is Load; the caller holds l.writing.
func (l *Logins) load() error {
	byKey := map[string]*accountLogins{}
	err := l.st.ForEach(store.BucketLogins, func(key string, value []byte) error {
		var r loginRecord
		if err := json.Unmarshal(value, &r); err != nil {
			return fmt.Errorf("former logins: %w", store.ErrCorrupted)
		}
		byKey[key] = &accountLogins{names: r.Names}
		return nil
	})
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byKey, l.byName, l.loaded = byKey, map[string][]string{}, true
	for key, a := range byKey {
		l.index(key, a)
	}
	return nil
}

// namesOf are the names the account a signs in with: the login, the UPN,
// the DN and, for a DN of an application, the value of its first RDN.
func namesOf(a *Account) []string {
	out := []string{a.SAM, a.UPN, a.DN}
	if dn, err := ldapfilter.ParseDN(a.DN); err == nil && len(dn.RDNs) > 0 {
		out = append(out, dn.RDN().AVAs[0].Value)
	}
	return out
}

func (l *Logins) index(key string, a *accountLogins) {
	for _, n := range a.names {
		if !slices.Contains(l.byName[n.Name], key) {
			l.byName[n.Name] = append(l.byName[n.Name], key)
		}
	}
}

func (l *Logins) unindex(key string) {
	a := l.byKey[key]
	if a == nil {
		return
	}
	for _, n := range a.names {
		if left := slices.DeleteFunc(l.byName[n.Name], func(k string) bool { return k == key }); len(left) > 0 {
			l.byName[n.Name] = left
		} else {
			delete(l.byName, n.Name)
		}
	}
	delete(l.byKey, key)
}

// Note remembers the names of the accounts of a copy of the directory. It
// writes only the accounts with a name that is new for them, all in one
// transaction.
func (l *Logins) Note(accts []Account) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	if !l.loaded {
		if err := l.load(); err != nil {
			return err
		}
	}
	at := l.now().UTC().Truncate(time.Second)
	next, write := map[string]*accountLogins{}, map[string][]byte{}
	for i := range accts {
		a := &accts[i]
		if a.NoID {
			continue
		}
		key := a.Key()
		names, changed := l.noted(key, namesOf(a), at)
		next[key] = &accountLogins{names: names, noted: true}
		if !changed {
			continue
		}
		rec := loginRecord{Names: names}
		raw, err := json.Marshal(rec)
		if err != nil {
			return fmt.Errorf("former logins: %w", err)
		}
		write[key] = raw
	}
	if len(write) > 0 {
		err := l.st.DataUpdate(func(tx *store.Tx) error {
			for key, raw := range write {
				if err := tx.Put(store.BucketLogins, key, raw); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("former logins: %w", err)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, a := range next {
		if write[key] != nil {
			l.unindex(key)
			l.index(key, a)
		}
		l.byKey[key] = a
	}
	return nil
}

// noted returns the names of the account key once it has the names now, and
// whether the record changes: a name it did not have before, or had
// before others since, is its name from now on.
func (l *Logins) noted(key string, now []string, at time.Time) (names []login, changed bool) {
	a := l.byKey[key]
	if a == nil {
		a = &accountLogins{}
	}
	names = slices.Clone(a.names)
	had := make([]bool, len(names))
	for i := range names {
		had[i], names[i].now = names[i].now, false
	}
	for _, n := range now {
		if n = loginName(n); n == "" {
			continue
		}
		i := slices.IndexFunc(names, func(x login) bool { return x.Name == n })
		switch {
		case i < 0:
			names, changed = append(names, login{Name: n, Since: at, now: true}), true
		case a.noted && i < len(had) && !had[i]:
			names[i].Since, names[i].now, changed = at, true, true
		default:
			names[i].now = true
		}
	}
	if len(names) > maxLogins {
		slices.SortStableFunc(names, func(a, b login) int {
			if a.now != b.now {
				if a.now {
					return 1
				}
				return -1
			}
			return a.Since.Compare(b.Since)
		})
		names = names[len(names)-maxLogins:]
	}
	return names, changed
}

// Owner returns the key of the account that has or had the first of names
// somebody has or had: the last one when several had it one after another.
// "" when nobody had them, or several have it at once. Before Load nobody
// has.
func (l *Logins) Owner(names ...string) string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, name := range names {
		name = loginName(name)
		owner, last, several, holders := "", time.Time{}, false, 0
		for _, key := range l.byName[name] {
			for _, n := range l.byKey[key].names {
				if n.now && n.Name == name {
					holders++
				}
				switch {
				case n.Name != name || n.Since.Before(last):
				case owner != "" && n.Since.Equal(last):
					several = true
				default:
					owner, last, several = key, n.Since, false
				}
			}
		}
		if several || holders > 1 {
			return ""
		}
		if owner != "" {
			return owner
		}
	}
	return ""
}

// Of returns the names kept of the account key, the oldest first.
func (l *Logins) Of(key string) []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	a := l.byKey[key]
	if a == nil {
		return nil
	}
	names := slices.Clone(a.names)
	slices.SortStableFunc(names, func(a, b login) int { return a.Since.Compare(b.Since) })
	out := make([]string, len(names))
	for i := range names {
		out[i] = names[i].Name
	}
	return out
}

// Forget deletes the names of the accounts keys.
func (l *Logins) Forget(keys ...string) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	for _, key := range keys {
		if err := l.st.Delete(store.BucketLogins, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("former logins: %w", err)
		}
		l.mu.Lock()
		l.unindex(key)
		l.mu.Unlock()
	}
	return nil
}

// Clear deletes the names of every account.
func (l *Logins) Clear() error {
	keys, err := l.st.Keys(store.BucketLogins)
	if err != nil {
		return fmt.Errorf("former logins: %w", err)
	}
	return l.Forget(keys...)
}
