// Package cfgstore keeps in the store what the admin console changes in
// the configuration at level 3 (SPEC §33.6): the draft of each account
// and the values of the console over keys of the configuration file; and
// which explanations of the console an account closed (SPEC §33.10).
//
// Every record lives in store.BucketConsoleConfig and is sealed by the
// store. A draft is what an administrator typed: it is kept whatever its
// values, with the digest of the value each key had when it entered the
// draft. A value of the console is a key the console applied; it holds
// over the value of the file until it is reset.
package cfgstore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/store"
)

// Sentinel errors, matched with errors.Is.
var (
	// ErrNotFound reports a draft or a value that is not there.
	ErrNotFound = errors.New("not found")
	// ErrTooMany reports a draft with more keys than MaxDraftKeys.
	ErrTooMany = errors.New("too many keys in the draft")
)

// MaxDraftKeys bounds the keys of one draft.
const MaxDraftKeys = 256

// Keys of the bucket.
const (
	prefixDraft = "draft/"
	prefixValue = "value/"
	prefixSeen  = "seen/"
)

// Store is the part of the store the package uses.
type Store interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	Update(bucket string, puts map[string][]byte, deletes []string) error
	ForEachPrefix(bucket, prefix string, fn func(key string, value []byte) error) error
}

// Draft is the draft of one account.
type Draft struct {
	// Account is the key of the account: the account key of the
	// directory copy, the name of the kind of the emergency administrator
	// for it.
	Account string `json:"account"`
	// Name is the name of the account when it last saved the draft.
	Name    string    `json:"name"`
	Started time.Time `json:"started"`
	Changed time.Time `json:"changed"`
	// Version is the digest of the configuration in force when the draft
	// started.
	Version string `json:"version"`
	// Values maps a key to the JSON text typed for it.
	Values map[string]string `json:"values"`
	// Base maps a key to the digest of the value the key had in force
	// when it entered the draft or was last reviewed.
	Base map[string]string `json:"base"`
	// Salt is random and never leaves the core: the digest of the draft,
	// which the console signs without seeing the values, tells nothing
	// about them.
	Salt string `json:"salt,omitempty"`
}

// ValueKey returns the key of the configuration a record of the bucket
// holds a value for; ok is false for any other record. The keys of records
// are readable while the store is locked.
func ValueKey(record string) (key string, ok bool) { return strings.CutPrefix(record, prefixValue) }

// SplitKey cuts the record key of a draft, or of the explanations an
// account closed, before the account; account is "" for a value.
func SplitKey(key string) (before, account string) {
	for _, p := range []string{prefixDraft, prefixSeen} {
		if rest, ok := strings.CutPrefix(key, p); ok {
			return p, rest
		}
	}
	return key, ""
}

// MovedDraft returns the edit of the record key that moves to another
// account (SPEC §16.1): a draft names its account. Nil: nothing to change.
func MovedDraft(key, to string) func([]byte) ([]byte, error) {
	if !strings.HasPrefix(key, prefixDraft) {
		return nil
	}
	return func(raw []byte) ([]byte, error) {
		var d Draft
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, fmt.Errorf("cfgstore: draft: %w", store.ErrCorrupted)
		}
		d.Account = to
		return json.Marshal(d)
	}
}

// EnsureSalt gives a draft without a salt a new one; it reports whether
// it did.
func (d *Draft) EnsureSalt() (bool, error) {
	if d.Salt != "" {
		return false, nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return false, fmt.Errorf("cfgstore: salt of a draft: %w", err)
	}
	d.Salt = hex.EncodeToString(b)
	return true, nil
}

// Keys returns the keys of the draft in order.
func (d Draft) Keys() []string {
	keys := make([]string, 0, len(d.Values))
	for k := range d.Values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Digest names exactly the values of the draft: the signature of the
// browser that applies the draft or asks to apply it covers it. The salt
// comes first, so the digest tells nothing about the values.
func (d Draft) Digest() string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s", len(d.Salt), d.Salt)
	for _, k := range d.Keys() {
		fmt.Fprintf(h, "%d:%s%d:%s", len(k), k, len(d.Values[k]), d.Values[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ValueDigest is the digest of the value of a key in force, as Draft.Base
// keeps it.
func ValueDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Value is a value of the console.
type Value struct {
	Key string `json:"key"`
	// Value is the JSON text of the value.
	Value   string    `json:"value"`
	Changed time.Time `json:"changed"`
	By      string    `json:"by"`
}

// Configs reads and writes the drafts and the values of the console.
type Configs struct {
	st Store
}

// New returns the drafts and values kept in st.
func New(st Store) *Configs { return &Configs{st: st} }

// Draft returns the draft of account; ok is false without one.
func (c *Configs) Draft(account string) (Draft, bool, error) {
	raw, err := c.st.Get(store.BucketConsoleConfig, prefixDraft+account)
	if errors.Is(err, store.ErrNotFound) {
		return Draft{}, false, nil
	}
	if err != nil {
		return Draft{}, false, err
	}
	var d Draft
	if err := json.Unmarshal(raw, &d); err != nil {
		return Draft{}, false, fmt.Errorf("cfgstore: draft: %w", err)
	}
	return d, true, nil
}

// PutDraft stores d as the draft of its account.
func (c *Configs) PutDraft(d Draft) error {
	if d.Account == "" {
		return errors.New("cfgstore: a draft without an account")
	}
	if len(d.Values) > MaxDraftKeys {
		return fmt.Errorf("%w: at most %d", ErrTooMany, MaxDraftKeys)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return c.st.Put(store.BucketConsoleConfig, prefixDraft+d.Account, raw)
}

// DeleteDraft removes the draft of account.
func (c *Configs) DeleteDraft(account string) error {
	err := c.st.Delete(store.BucketConsoleConfig, prefixDraft+account)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// Drafts returns every draft in the order of the accounts.
func (c *Configs) Drafts() ([]Draft, error) {
	var out []Draft
	err := c.st.ForEachPrefix(store.BucketConsoleConfig, prefixDraft, func(_ string, raw []byte) error {
		var d Draft
		if err := json.Unmarshal(raw, &d); err != nil {
			return fmt.Errorf("cfgstore: draft: %w", err)
		}
		out = append(out, d)
		return nil
	})
	return out, err
}

// DropDrafts removes the drafts of the accounts keep refuses and returns
// their accounts.
func (c *Configs) DropDrafts(keep func(account string) bool) ([]Draft, error) {
	drafts, err := c.Drafts()
	if err != nil {
		return nil, err
	}
	var gone []Draft
	var keys []string
	for _, d := range drafts {
		if !keep(d.Account) {
			gone = append(gone, d)
			keys = append(keys, prefixDraft+d.Account)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return gone, c.st.Update(store.BucketConsoleConfig, nil, keys)
}

// Seen returns the explanations the account closed.
func (c *Configs) Seen(account string) ([]string, error) {
	raw, err := c.st.Get(store.BucketConsoleConfig, prefixSeen+account)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("cfgstore: explanations closed by an account: %w", err)
	}
	return out, nil
}

// MarkSeen keeps that the account closed the explanation name.
func (c *Configs) MarkSeen(account, name string) error {
	seen, err := c.Seen(account)
	if err != nil || slices.Contains(seen, name) {
		return err
	}
	raw, err := json.Marshal(append(seen, name))
	if err != nil {
		return fmt.Errorf("cfgstore: %w", err)
	}
	return c.st.Put(store.BucketConsoleConfig, prefixSeen+account, raw)
}

// DropSeen forgets the explanations closed by the accounts keep refuses.
func (c *Configs) DropSeen(keep func(account string) bool) error {
	var keys []string
	err := c.st.ForEachPrefix(store.BucketConsoleConfig, prefixSeen, func(key string, _ []byte) error {
		if !keep(strings.TrimPrefix(key, prefixSeen)) {
			keys = append(keys, key)
		}
		return nil
	})
	if err != nil || len(keys) == 0 {
		return err
	}
	return c.st.Update(store.BucketConsoleConfig, nil, keys)
}

// Values returns the values of the console by key.
func (c *Configs) Values() (map[string]Value, error) {
	out := map[string]Value{}
	err := c.st.ForEachPrefix(store.BucketConsoleConfig, prefixValue, func(key string, raw []byte) error {
		var v Value
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("cfgstore: value: %w", err)
		}
		out[strings.TrimPrefix(key, prefixValue)] = v
		return nil
	})
	return out, err
}

// Apply stores set as values of the console, removes the values of the
// keys of drop and the draft of account (none for ""), in one
// transaction.
func (c *Configs) Apply(account string, set []Value, drop []string) error {
	puts := make(map[string][]byte, len(set))
	for _, v := range set {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		puts[prefixValue+v.Key] = raw
	}
	deletes := make([]string, 0, len(drop)+1)
	for _, k := range drop {
		deletes = append(deletes, prefixValue+k)
	}
	if account != "" {
		deletes = append(deletes, prefixDraft+account)
	}
	return c.st.Update(store.BucketConsoleConfig, puts, deletes)
}

// Reset removes the values of the console of keys and returns the keys
// that had one; none of them is ErrNotFound.
func (c *Configs) Reset(keys []string) ([]string, error) {
	vals, err := c.Values()
	if err != nil {
		return nil, err
	}
	var had []string
	for _, k := range keys {
		if _, ok := vals[k]; ok {
			had = append(had, k)
		}
	}
	if len(had) == 0 {
		return nil, ErrNotFound
	}
	slices.Sort(had)
	return had, c.Apply("", nil, had)
}

// ResetAll removes every value of the console and returns their keys.
func (c *Configs) ResetAll() ([]string, error) {
	vals, err := c.Values()
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, nil
	}
	slices.Sort(keys)
	return keys, c.Apply("", nil, keys)
}
