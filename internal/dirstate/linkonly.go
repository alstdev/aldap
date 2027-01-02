package dirstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"aldap/internal/store"
)

// LinkOnly are the accounts that lost a password of Insigno or 2FA without
// leaving the directory (SPEC §50.3): erased by their term, or left behind
// under the key of a former entry. The password of the directory does not
// stand in for what they lack until they use a link of an administrator. It is
// safe for concurrent use.
type LinkOnly struct {
	st  Store
	now func() time.Time

	writing sync.Mutex
	mu      sync.RWMutex
	keys    map[string]bool
}

// linkOnlyRecord is the stored record of an account.
type linkOnlyRecord struct {
	Since time.Time `json:"since"`
}

// NewLinkOnly returns the accounts kept in st; now is the clock (nil:
// time.Now). Load them before use.
func NewLinkOnly(st Store, now func() time.Time) *LinkOnly {
	if now == nil {
		now = time.Now
	}
	return &LinkOnly{st: st, now: now, keys: map[string]bool{}}
}

// Load reads the keys, which are readable while the store is locked.
func (l *LinkOnly) Load() error {
	l.writing.Lock()
	defer l.writing.Unlock()
	keys, err := l.st.Keys(store.BucketLinkOnly)
	if err != nil {
		return fmt.Errorf("accounts that need a link: %w", err)
	}
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	l.mu.Lock()
	l.keys = m
	l.mu.Unlock()
	return nil
}

// Has reports whether the account key needs a link.
func (l *LinkOnly) Has(key string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.keys[key]
}

// Keys are the accounts that need a link.
func (l *LinkOnly) Keys() map[string]bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return maps.Clone(l.keys)
}

// Add marks the account key.
func (l *LinkOnly) Add(key string) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	if key == "" || l.Has(key) {
		return nil
	}
	raw, err := json.Marshal(linkOnlyRecord{Since: l.now().UTC().Truncate(time.Second)})
	if err == nil {
		err = l.st.Put(store.BucketLinkOnly, key, raw)
	}
	if err != nil {
		return fmt.Errorf("accounts that need a link: %w", err)
	}
	l.mu.Lock()
	l.keys[key] = true
	l.mu.Unlock()
	return nil
}

// Remove takes the mark away: the account used a link, or its data are erased.
func (l *LinkOnly) Remove(key string) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	if !l.Has(key) {
		return nil
	}
	if err := l.st.Delete(store.BucketLinkOnly, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("accounts that need a link: %w", err)
	}
	l.mu.Lock()
	delete(l.keys, key)
	l.mu.Unlock()
	return nil
}
