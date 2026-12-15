package dirstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"aldap/internal/store"
)

// ActivityStore is the part of the store the marks of activity use.
type ActivityStore interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	Keys(bucket string) ([]string, error)
}

// activityRefresh is how often the time of the last action of an
// account is written again: a mark tells whether and roughly when an
// account acted, and a bind with an own password does not write the
// store every time.
const activityRefresh = time.Hour

// Mark is the mark of activity of an account (SPEC §32.3): the times of
// its first and last action and of its last sign-in to the console. What
// the actions were stays in the events.
type Mark struct {
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Console time.Time `json:"console,omitzero"`
}

// Activity keeps the marks of activity of the accounts in the store,
// keyed by account key. It is safe for concurrent use.
type Activity struct {
	st     ActivityStore
	bucket string
	now    func() time.Time

	mu      sync.Mutex
	written map[string]time.Time // key → time of the last write of Last
}

// NewActivity returns the marks of activity kept in st; now is the
// clock (nil: time.Now).
func NewActivity(st ActivityStore, now func() time.Time) *Activity {
	if now == nil {
		now = time.Now
	}
	return &Activity{st: st, bucket: store.BucketActivity, now: now, written: map[string]time.Time{}}
}

// Touch marks an action of the account key: a sign-in, a bind with the
// own password, an action in the console; console marks a sign-in to
// the console. The time of the last action is written at most once per
// activityRefresh; the first mark and a sign-in to the console are
// written at once.
func (a *Activity) Touch(key string, console bool) error {
	if a == nil || key == "" {
		return nil
	}
	now := a.now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	if w, ok := a.written[key]; ok && !console && now.Sub(w) < activityRefresh {
		return nil
	}
	m, _, err := a.get(key)
	if err != nil {
		return err
	}
	if m.First.IsZero() {
		m.First = now
	}
	m.Last = now
	if console {
		m.Console = now
	}
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("activity: %w", err)
	}
	if err := a.st.Put(a.bucket, key, b); err != nil {
		return fmt.Errorf("activity: %w", err)
	}
	a.written[key] = now
	return nil
}

// Get returns the mark of the account key and whether it has one.
func (a *Activity) Get(key string) (Mark, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.get(key)
}

func (a *Activity) get(key string) (Mark, bool, error) {
	b, err := a.st.Get(a.bucket, key)
	if errors.Is(err, store.ErrNotFound) || (err == nil && b == nil) {
		return Mark{}, false, nil
	}
	if err != nil {
		return Mark{}, false, fmt.Errorf("activity: %w", err)
	}
	var m Mark
	if err := json.Unmarshal(b, &m); err != nil {
		return Mark{}, false, fmt.Errorf("activity: %w", err)
	}
	return m, true, nil
}

// Keys returns the keys of the accounts with a mark.
func (a *Activity) Keys() (map[string]bool, error) {
	keys, err := a.st.Keys(a.bucket)
	if err != nil {
		return nil, fmt.Errorf("activity: %w", err)
	}
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out, nil
}

// Forget deletes the mark of the account key (its data are deleted,
// SPEC §27.5).
func (a *Activity) Forget(key string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.written, key)
	if err := a.st.Delete(a.bucket, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("activity: %w", err)
	}
	return nil
}
