package dirstate

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

const (
	// maxLogins bounds the names kept of one account; the oldest go first.
	maxLogins = 50
	// seenStep is how old the time an account was last seen gets before it is
	// written again: terms are counted in days.
	seenStep = 24 * time.Hour
)

// login is a name an account signs in with and when the account got it.
type login struct {
	Name  string    `json:"n"`
	Since time.Time `json:"t"`
	// Leaf: only the first part of a DN is this name. An application signs in
	// with it, so the sign-in belongs to the account; but it is no login, UPN
	// or DN, and nobody is stopped for it (SPEC §50.3).
	Leaf bool `json:"l,omitempty"`
	// now: the account had it when it was last noted (not stored).
	now bool
}

// loginRecord is the stored record of an account.
type loginRecord struct {
	Names []login `json:"names"`
	// ID is the entryUUID of an account whose key is made of it: what the
	// directory is asked by. The objectGUID is the key itself.
	ID string `json:"id,omitempty"`
	// Seen is when a directory had the account last, to seenStep.
	Seen time.Time `json:"seen,omitzero"`
	// Decided are the keys of the entries an administrator compared the
	// account with (SPEC §50.3).
	Decided []string `json:"decided,omitempty"`
}

// accountLogins are the names of an account; noted: Note saw it since the
// record was read.
type accountLogins struct {
	loginRecord
	noted bool
}

// NameBook is the memory of Logins: the names the accounts have and had. It
// is not safe for concurrent use.
type NameBook struct {
	byKey  map[string]*accountLogins
	byName map[string][]string
}

// NewNameBook returns a book without accounts.
func NewNameBook() *NameBook {
	return &NameBook{byKey: map[string]*accountLogins{}, byName: map[string][]string{}}
}

// Clone returns a book that changes apart from b.
func (b *NameBook) Clone() *NameBook {
	c := &NameBook{byKey: maps.Clone(b.byKey), byName: make(map[string][]string, len(b.byName))}
	for name, keys := range b.byName {
		c.byName[name] = slices.Clone(keys)
	}
	return c
}

// Logins remembers the names the accounts of the directory had, keyed by
// account key: a sign-in under a former name still belongs to its account
// (SPEC §38.5), and an entry that gets the name of another one is looked at
// before it signs in (SPEC §50.3). It is safe for concurrent use.
type Logins struct {
	st  *store.Store
	now func() time.Time

	// writing lets one change of the records go at a time; mu guards the
	// names in memory, so a sign-in never waits for the store.
	writing sync.Mutex
	mu      sync.RWMutex
	loaded  bool
	book    *NameBook
}

// NewLogins returns the names kept in st; now is the clock (nil: time.Now).
func NewLogins(st *store.Store, now func() time.Time) *Logins {
	if now == nil {
		now = time.Now
	}
	return &Logins{st: st, now: now, book: NewNameBook()}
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

// Load reads the records once the store is unlocked. A record that cannot be
// read stops nothing but itself: the names of the others are in force, and the
// error tells how many were lost.
func (l *Logins) Load() error {
	l.writing.Lock()
	defer l.writing.Unlock()
	return l.load()
}

// load is Load; the caller holds l.writing.
func (l *Logins) load() error {
	book := NewNameBook()
	unread, err := l.st.ReadEach(store.BucketLogins, func(key string, value []byte) error {
		var r loginRecord
		if json.Unmarshal(value, &r) != nil {
			return store.ErrCorrupted
		}
		book.put(key, &accountLogins{loginRecord: r})
		return nil
	})
	if err != nil {
		return fmt.Errorf("former logins: %w", err)
	}
	l.mu.Lock()
	l.book, l.loaded = book, true
	l.mu.Unlock()
	if len(unread) > 0 {
		return fmt.Errorf("former logins: %d records: %w", len(unread), store.ErrCorrupted)
	}
	return nil
}

// ready reads the records when nobody has; the caller holds l.writing.
func (l *Logins) ready() error {
	if l.loaded {
		return nil
	}
	if err := l.load(); err != nil && !l.loaded {
		return err
	}
	return nil
}

// namesOf are the names of an account in the form they are compared in: the
// login, the UPN and the DN.
func namesOf(a *Account) []string {
	out := make([]string, 0, 4)
	for _, n := range []string{a.SAM, a.UPN, a.DN} {
		if n = loginName(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// leafOf is the value of the first part of a DN, which an application signs
// in with.
func leafOf(dn string) string {
	if d, err := ldapfilter.ParseDN(dn); err == nil && len(d.RDNs) > 0 {
		return loginName(d.RDN().AVAs[0].Value)
	}
	return ""
}

// put replaces the record of key.
func (b *NameBook) put(key string, a *accountLogins) {
	b.drop(key)
	b.byKey[key] = a
	for _, n := range a.Names {
		if !slices.Contains(b.byName[n.Name], key) {
			b.byName[n.Name] = append(b.byName[n.Name], key)
		}
	}
}

// drop takes the record of key out.
func (b *NameBook) drop(key string) {
	a := b.byKey[key]
	if a == nil {
		return
	}
	for _, n := range a.Names {
		left := make([]string, 0, len(b.byName[n.Name]))
		for _, k := range b.byName[n.Name] {
			if k != key {
				left = append(left, k)
			}
		}
		if len(left) > 0 {
			b.byName[n.Name] = left
		} else {
			delete(b.byName, n.Name)
		}
	}
	delete(b.byKey, key)
}

// Names are the logins, UPNs and DNs the account key has and had; ok is false
// when the book does not know it.
func (b *NameBook) Names(key string) (names []string, ok bool) {
	a := b.byKey[key]
	if a == nil {
		return nil, false
	}
	for _, n := range a.Names {
		if !n.Leaf {
			names = append(names, n.Name)
		}
	}
	return names, true
}

// Having are the keys of the accounts that have or had name as a login, a UPN
// or a DN.
func (b *NameBook) Having(name string) []string {
	var out []string
	for _, key := range b.byName[name] {
		if slices.ContainsFunc(b.byKey[key].Names, func(n login) bool { return n.Name == name && !n.Leaf }) {
			out = append(out, key)
		}
	}
	return out
}

// Decided reports whether an administrator compared the account key with the
// entry former.
func (b *NameBook) Decided(key, former string) bool {
	a := b.byKey[key]
	return a != nil && slices.Contains(a.Decided, former)
}

// Decide is Logins.Decide of the book alone.
func (b *NameBook) Decide(key string, former ...string) { b.put(key, b.decided(key, former)) }

// decided returns the record of the account key once it was compared with the
// entries former.
func (b *NameBook) decided(key string, former []string) *accountLogins {
	a := b.byKey[key]
	if a == nil {
		a = &accountLogins{}
	}
	next := &accountLogins{loginRecord: a.loginRecord, noted: a.noted}
	next.Decided = slices.Clone(a.Decided)
	for _, f := range former {
		if !slices.Contains(next.Decided, f) {
			next.Decided = append(next.Decided, f)
		}
	}
	return next
}

// Note remembers the names of an account with a key; changed reports whether
// its record is another one now.
func (b *NameBook) Note(a *Account, at time.Time) (changed bool) {
	if a.Key() == "" {
		return false
	}
	next, changed := b.noted(a, at)
	b.keep(a.Key(), next, changed)
	return changed
}

// keep takes what noted returned.
func (b *NameBook) keep(key string, next *accountLogins, changed bool) {
	if changed {
		b.put(key, next)
		return
	}
	b.byKey[key] = next
}

// noted returns the record of an account once it has the names it has now,
// and whether it differs from the stored one: a name it did not have before,
// or had before others since, is its name from now on.
func (b *NameBook) noted(a *Account, at time.Time) (next *accountLogins, changed bool) {
	old := b.byKey[a.Key()]
	if old == nil {
		old, changed = &accountLogins{}, true
	}
	next = &accountLogins{loginRecord: old.loginRecord, noted: true}
	next.Names = slices.Clone(old.Names)
	had := make([]bool, len(next.Names))
	for i := range next.Names {
		had[i], next.Names[i].now = next.Names[i].now, false
	}
	have := func(name string, leaf bool) {
		if name == "" {
			return
		}
		i := slices.IndexFunc(next.Names, func(x login) bool { return x.Name == name })
		switch {
		case i < 0:
			next.Names, changed = append(next.Names, login{Name: name, Since: at, Leaf: leaf, now: true}), true
			return
		case next.Names[i].Leaf && !leaf:
			next.Names[i].Leaf, next.Names[i].Since, changed = false, at, true
		case old.noted && i < len(had) && !had[i] && !next.Names[i].now:
			next.Names[i].Since, changed = at, true
		}
		next.Names[i].now = true
	}
	for _, n := range namesOf(a) {
		have(n, false)
	}
	have(leafOf(a.DN), true)
	next.trim()
	if a.GUID == "" && next.ID != a.ID {
		next.ID, changed = a.ID, true
	}
	if at.Sub(next.Seen) >= seenStep {
		next.Seen, changed = at, true
	}
	return next, changed
}

// trim leaves the latest names, those the account has now before the others.
func (a *accountLogins) trim() {
	if len(a.Names) <= maxLogins {
		return
	}
	slices.SortStableFunc(a.Names, func(x, y login) int {
		if x.now != y.now {
			if x.now {
				return 1
			}
			return -1
		}
		return x.Since.Compare(y.Since)
	})
	a.Names = a.Names[len(a.Names)-maxLogins:]
}

// Note remembers the names of accounts a directory has. It writes only the
// accounts whose record changes, all in one transaction.
func (l *Logins) Note(accts []Account) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	if err := l.ready(); err != nil {
		return err
	}
	at := l.now().UTC().Truncate(time.Second)
	next, write := map[string]*accountLogins{}, map[string]bool{}
	for i := range accts {
		if key := accts[i].Key(); key != "" {
			a, changed := l.book.noted(&accts[i], at)
			next[key], write[key] = a, changed
		}
	}
	return l.write(next, write)
}

// Decide remembers that the account key was compared with the entries former.
func (l *Logins) Decide(key string, former ...string) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	if err := l.ready(); err != nil {
		return err
	}
	return l.write(map[string]*accountLogins{key: l.book.decided(key, former)}, map[string]bool{key: true})
}

// write stores the records of next that write names, then takes all of next
// into the book; the caller holds l.writing.
func (l *Logins) write(next map[string]*accountLogins, write map[string]bool) error {
	raws := map[string][]byte{}
	for key, a := range next {
		if !write[key] {
			continue
		}
		raw, err := json.Marshal(a.loginRecord)
		if err != nil {
			return fmt.Errorf("former logins: %w", err)
		}
		raws[key] = raw
	}
	if len(raws) > 0 {
		err := l.st.DataUpdate(func(tx *store.Tx) error {
			for key, raw := range raws {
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
		l.book.keep(key, a, write[key])
	}
	return nil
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
		for _, key := range l.book.byName[name] {
			for _, n := range l.book.byKey[key].Names {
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
	a := l.book.byKey[key]
	if a == nil {
		return nil
	}
	names := slices.Clone(a.Names)
	slices.SortStableFunc(names, func(a, b login) int { return a.Since.Compare(b.Since) })
	out := make([]string, len(names))
	for i := range names {
		out[i] = names[i].Name
	}
	return out
}

// Names is NameBook.Names.
func (l *Logins) Names(key string) (names []string, ok bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.book.Names(key)
}

// Having is NameBook.Having.
func (l *Logins) Having(name string) []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.book.Having(name)
}

// Decided is NameBook.Decided.
func (l *Logins) Decided(key, former string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.book.Decided(key, former)
}

// Compared are the entries an administrator compared the account key with.
func (l *Logins) Compared(key string) []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	a := l.book.byKey[key]
	if a == nil {
		return nil
	}
	return slices.Clone(a.Decided)
}

// Identifier is the identifier of the account key in a directory of scheme s:
// what its entry is looked for by there. ok is false when the key is not of
// such a directory, which then has no such entry; known is false when nothing
// says what to look for.
func (l *Logins) Identifier(s identity.Scheme, key string) (id string, ok, known bool) {
	if identity.IsUUIDKey(key) != (s == identity.UUID) {
		return "", false, true
	}
	if s == identity.GUID {
		raw, err := hex.DecodeString(key)
		return string(raw), true, err == nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if a := l.book.byKey[key]; a != nil && a.ID != "" {
		return a.ID, true, true
	}
	return "", true, false
}

// Loaded reports whether the records were read.
func (l *Logins) Loaded() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.loaded
}

// Known reports whether the account is remembered by every name it has now,
// and as somebody the directory had of late: Note would change nothing.
func (l *Logins) Known(a *Account) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	r := l.book.byKey[a.Key()]
	if r == nil || l.now().Sub(r.Seen) >= seenStep {
		return false
	}
	for _, n := range namesOf(a) {
		if !slices.ContainsFunc(r.Names, func(x login) bool { return x.Name == n && x.now && !x.Leaf }) {
			return false
		}
	}
	return true
}

// Unseen lists the accounts no directory had since before: none that had been
// seen since is among them, and one may come up to seenStep later.
func (l *Logins) Unseen(before time.Time) []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []string
	for key, a := range l.book.byKey {
		if a.Seen.Before(before.Add(-seenStep)) {
			out = append(out, key)
		}
	}
	return out
}

// Strip deletes the names of the account key. With id it keeps the identifier,
// by which the directory is asked about the entry; it always keeps that the
// account was compared with the entries recorded reports.
func (l *Logins) Strip(key string, id bool, recorded func(former string) bool) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	if err := l.ready(); err != nil {
		return err
	}
	old := l.book.byKey[key]
	if old == nil {
		return l.forget(key)
	}
	left := loginRecord{Seen: old.Seen}
	if id {
		left.ID = old.ID
	}
	for _, former := range old.Decided {
		if recorded(former) {
			left.Decided = append(left.Decided, former)
		}
	}
	if left.ID == "" && len(left.Decided) == 0 {
		return l.forget(key)
	}
	return l.write(map[string]*accountLogins{key: {loginRecord: left}}, map[string]bool{key: true})
}

// Forget deletes the names of the accounts keys.
func (l *Logins) Forget(keys ...string) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	return l.forget(keys...)
}

// forget is Forget; the caller holds l.writing.
func (l *Logins) forget(keys ...string) error {
	for _, key := range keys {
		if err := l.st.Delete(store.BucketLogins, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("former logins: %w", err)
		}
		l.mu.Lock()
		l.book.drop(key)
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
