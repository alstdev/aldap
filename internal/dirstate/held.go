package dirstate

// This file: an entry with a name that belonged to another entry (SPEC §50.3).
// An account deleted and created again has a new identifier, so a block, 2FA
// and a password of Insigno kept under the former one are not its own. It
// waits until an administrator says whether it is the same person.
//
// The rule itself, Formers and Missing, has no store and no directory: the
// copies, the sign-ins, the selection of administrators and the model of the
// rules (SPEC §50.7) call the same functions.

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/store"
)

// Memory is what the rule reads of what the core keeps.
type Memory interface {
	// Names are the names the account key has and had; ok is false when the
	// core does not know it.
	Names(key string) (names []string, ok bool)
	// Having are the keys of the accounts that have or had the name, which is
	// in the form of Names.
	Having(name string) []string
	// Recorded reports whether the account key has, or had before its data
	// were erased by their term, a password of Insigno, 2FA, a block or a lock
	// for inactivity.
	Recorded(key string) bool
	// Decided reports whether an administrator compared the account key with
	// the entry former.
	Decided(key, former string) bool
}

// Formers returns the keys of the other accounts whose name a just got and
// that have or had records, sorted: when the core sees a for the first time,
// by every name of a, and later by the names that are new for it, as long as a
// has no records of its own.
func Formers(a *Account, m Memory) []string {
	key := a.Key()
	if key == "" {
		return nil
	}
	known, ok := m.Names(key)
	names := slices.DeleteFunc(namesOf(a), func(n string) bool { return slices.Contains(known, n) })
	if len(names) == 0 || ok && m.Recorded(key) {
		return nil
	}
	var out []string
	for _, n := range names {
		for _, k := range m.Having(n) {
			if k != key && !slices.Contains(out, k) && !m.Decided(key, k) && m.Recorded(k) {
				out = append(out, k)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Namesakes returns the keys of the accounts that have or had a name of a,
// which has no key of its own to tell them by.
func Namesakes(a *Account, having func(name string) []string) []string {
	var out []string
	for _, n := range namesOf(a) {
		for _, k := range having(n) {
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// Former is an entry whose name somebody else has got.
type Former struct {
	Key string `json:"key"`
	// Unasked: the directory did not say whether it still has the entry. It is
	// asked again.
	Unasked bool `json:"unasked,omitempty"`
}

// Missing asks the directory about the entries of formers and returns those it
// does not have: the others are there, so they are other people. there returns
// an error when the directory did not say; such an entry counts as missing
// until it does, and the first error is returned with the list.
func Missing(formers []string, there func(key string) (bool, error)) ([]Former, error) {
	var out []Former
	var first error
	for _, k := range formers {
		ok, err := there(k)
		if first == nil {
			first = err
		}
		if err != nil || !ok {
			out = append(out, Former{Key: k, Unasked: err != nil})
		}
	}
	return out, first
}

// Hold is an account that waits for a decision of an administrator.
type Hold struct {
	Key string `json:"-"`
	// Account and Upstream are who waits and where it was found.
	Account  Account `json:"account"`
	Upstream string  `json:"upstream"`
	// Of are the entries whose name it has.
	Of    []Former  `json:"of"`
	Since time.Time `json:"since"`
	// Pending marks a key whose record cannot be read yet (store locked).
	Pending bool `json:"-"`
}

// Has reports whether the account waits because of the entry former.
func (h *Hold) Has(former string) bool {
	return slices.ContainsFunc(h.Of, func(f Former) bool { return f.Key == former })
}

// ErrNotHeld says that the account does not wait for a decision.
var ErrNotHeld = errors.New("the account does not wait for a decision")

// Holds are the accounts that wait. They are kept under their own keys, which
// are readable while the store is locked, and nothing but a decision, or the
// erasing of the account itself, ends a wait. It is safe for concurrent use.
type Holds struct {
	st  Store
	now func() time.Time

	// writing lets one change of the records go at a time.
	writing sync.Mutex
	mu      sync.RWMutex
	byKey   map[string]Hold
}

// NewHolds returns the accounts of st that wait; now is the clock (nil:
// time.Now). Load them before use.
func NewHolds(st Store, now func() time.Time) *Holds {
	if now == nil {
		now = time.Now
	}
	return &Holds{st: st, now: now, byKey: map[string]Hold{}}
}

// Load reads the records, the keys alone while the store is locked. When the
// records cannot be read, the keys still wait and the error is returned.
func (h *Holds) Load() error {
	h.writing.Lock()
	defer h.writing.Unlock()
	keys, err := h.st.Keys(store.BucketNameHeld)
	if err != nil {
		return fmt.Errorf("accounts that wait for a decision: %w", err)
	}
	byKey := make(map[string]Hold, len(keys))
	for _, k := range keys {
		byKey[k] = Hold{Key: k, Pending: true}
	}
	if !h.st.Locked() {
		err = h.st.ForEach(store.BucketNameHeld, func(k string, raw []byte) error {
			var r Hold
			if err := json.Unmarshal(raw, &r); err != nil {
				return fmt.Errorf("record %s: %w", k, store.ErrCorrupted)
			}
			r.Key = k
			byKey[k] = r
			return nil
		})
	}
	h.mu.Lock()
	h.byKey = byKey
	h.mu.Unlock()
	if err != nil {
		return fmt.Errorf("accounts that wait for a decision: %w", err)
	}
	return nil
}

// Any reports whether somebody waits.
func (h *Holds) Any() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.byKey) > 0
}

// Held reports whether the account key waits.
func (h *Holds) Held(key string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.byKey[key]
	return ok
}

// Find returns the record of the account key.
func (h *Holds) Find(key string) (Hold, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	r, ok := h.byKey[key]
	return r, ok
}

// List returns the accounts that wait, sorted by the name.
func (h *Holds) List() []Hold {
	h.mu.RLock()
	out := make([]Hold, 0, len(h.byKey))
	for _, r := range h.byKey {
		out = append(out, r)
	}
	h.mu.RUnlock()
	slices.SortFunc(out, func(a, b Hold) int {
		if c := strings.Compare(strings.ToLower(a.Account.Name()), strings.ToLower(b.Account.Name())); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

// Add makes the account of a directory wait because of the entries of; fresh
// reports whether it did not wait before. It waits from this moment even when
// the record cannot be written: the error tells that a restart would forget it.
func (h *Holds) Add(a *Account, upstream string, of []Former) (fresh bool, err error) {
	h.writing.Lock()
	defer h.writing.Unlock()
	key := a.Key()
	r, known := h.Find(key)
	if r.Pending {
		return false, nil // it waits, and its record is read with the others
	}
	if !known {
		r = Hold{Key: key, Since: h.now().UTC().Truncate(time.Second)}
	}
	r.Account, r.Upstream, r.Of = *a, upstream, slices.Clone(r.Of)
	for _, f := range of {
		if i := slices.IndexFunc(r.Of, func(x Former) bool { return x.Key == f.Key }); i >= 0 {
			r.Of[i].Unasked = r.Of[i].Unasked && f.Unasked
		} else {
			r.Of = append(r.Of, f)
		}
	}
	h.mu.Lock()
	h.byKey[key] = r
	h.mu.Unlock()
	return !known, h.put(r)
}

func (h *Holds) put(r Hold) error {
	raw, err := json.Marshal(r)
	if err == nil {
		err = h.st.Put(store.BucketNameHeld, r.Key, raw)
	}
	if err != nil {
		return fmt.Errorf("accounts that wait for a decision: %w", err)
	}
	return nil
}

// Settle ends the wait of the account key because of the entries formers: it
// signs in once no other one is left.
func (h *Holds) Settle(key string, formers ...string) error {
	h.writing.Lock()
	defer h.writing.Unlock()
	r, ok := h.Find(key)
	switch {
	case !ok:
		return ErrNotHeld
	case r.Pending:
		return store.ErrLocked
	}
	r.Of = slices.DeleteFunc(slices.Clone(r.Of), func(f Former) bool { return slices.Contains(formers, f.Key) })
	if len(r.Of) == 0 {
		return h.forget(key)
	}
	if err := h.put(r); err != nil {
		return err
	}
	h.mu.Lock()
	h.byKey[key] = r
	h.mu.Unlock()
	return nil
}

// Forget deletes the record of an account whose own data are erased.
func (h *Holds) Forget(key string) error {
	h.writing.Lock()
	defer h.writing.Unlock()
	return h.forget(key)
}

// forget is Forget; the caller holds writing.
func (h *Holds) forget(key string) error {
	if err := h.st.Delete(store.BucketNameHeld, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("accounts that wait for a decision: %w", err)
	}
	h.mu.Lock()
	delete(h.byKey, key)
	h.mu.Unlock()
	return nil
}
