// Package dirstate keeps the state ALDAP holds about directory accounts.
// This file: ALDAP blocks (SPEC §17.4), an administrator's decision kept
// in the store that is stronger than the directory: a blocked account
// cannot bind, disappears from searches and from virtual group members.
//
// The record key of an account is its objectGUID (hex) or, without one,
// the SHA-256 of the lower-case canonical upstream DN (hex). Record keys
// are readable while the store is locked, so the blocks hold from the
// start even when the second key half is not available yet: each key is
// then treated as blocked without an end until the records can be read.
package dirstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

// Store is the part of the encrypted store the blocks use.
type Store interface {
	Locked() bool
	Keys(bucket string) ([]string, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Sources of a change (event data.source).
const (
	SourcePanel  = "panel"
	SourceAPI    = "api"
	SourceCLI    = "cli"
	SourceExpiry = "expiry"
)

// MaxReasonLen bounds the reason text (characters).
const MaxReasonLen = 500

// Errors, matched with errors.Is.
var (
	ErrBlocked    = errors.New("account is already blocked")
	ErrNotBlocked = errors.New("account is not blocked")
	ErrReason     = errors.New("a reason is required")
	ErrUntil      = errors.New("the end of the block must be in the future")
	ErrLocked     = store.ErrLocked
)

// Block is one ALDAP block.
type Block struct {
	// Key is the account key (AccountKey).
	Key string `json:"key"`
	// Account is the account name as the directory spells it
	// (sAMAccountName or uid); DN and Upstream are where it was found.
	Account  string    `json:"account"`
	DN       string    `json:"dn"`
	Upstream string    `json:"upstream"`
	Reason   string    `json:"reason"`
	By       string    `json:"by"`
	Source   string    `json:"source"`
	Created  time.Time `json:"created"`
	Until    time.Time `json:"until,omitzero"`
	// Pending marks a key whose record cannot be read yet (store locked).
	Pending bool `json:"-"`
}

// Active reports whether the block holds at t.
func (b *Block) Active(t time.Time) bool { return b.Pending || b.Until.IsZero() || t.Before(b.Until) }

// AccountKey is the record key of an account: hex objectGUID (raw bytes as
// the directory returns them) or, without one, hex SHA-256 of the
// lower-case canonical upstream DN.
func AccountKey(guid, dn string) string {
	if guid != "" {
		return hex.EncodeToString([]byte(guid))
	}
	sum := sha256.Sum256([]byte(canonicalDN(dn)))
	return hex.EncodeToString(sum[:])
}

// IDKey is the record key of a kind = "generic" account keyed by the
// value of id_attribute: hex SHA-256 of the value (SPEC §16.1).
func IDKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// KeyScheme is how the records of the accounts of a kind = "generic"
// upstream are keyed (SPEC §16.1): by the value of Attr (id_attribute),
// or by the DN when Attr is empty. While the store still keys them by
// another scheme, Moving is set and From names its attribute ("" = DN).
type KeyScheme struct {
	Attr   string
	Moving bool
	From   string
}

// Attrs lists the attributes the scheme reads from an entry.
func (k KeyScheme) Attrs() []string {
	var out []string
	if k.Attr != "" {
		out = append(out, k.Attr)
	}
	if k.Moving && k.From != "" && !strings.EqualFold(k.From, k.Attr) {
		out = append(out, k.From)
	}
	return out
}

// Apply sets ID, NoID and PrevKey of a kind = "generic" account from the
// values of its entry.
func (k KeyScheme) Apply(a *Account, values func(attr string) []string) {
	if k.Attr != "" {
		if v := values(k.Attr); len(v) == 1 && v[0] != "" {
			a.ID = v[0]
		} else {
			a.NoID = true
		}
	}
	if !k.Moving {
		return
	}
	if k.From == "" {
		a.PrevKey = AccountKey("", a.DN)
	} else if v := values(k.From); len(v) == 1 && v[0] != "" {
		a.PrevKey = IDKey(v[0])
	}
}

func canonicalDN(dn string) string {
	if p, err := ldapfilter.ParseDN(dn); err == nil {
		return strings.ToLower(p.Canonical())
	}
	return strings.ToLower(strings.TrimSpace(dn))
}

// Options tune Blocks.
type Options struct {
	Events events.Sink
	Logger *slog.Logger
	Now    func() time.Time
}

// Blocks is the set of ALDAP blocks with an in-memory index; it is safe
// for concurrent use.
type Blocks struct {
	st  Store
	ev  events.Sink
	log *slog.Logger
	now func() time.Time

	mu    sync.RWMutex
	byKey map[string]Block
	byDN  map[string]string // canonical DN → key
}

// New returns the blocks of st; call Load before use.
func New(st Store, o Options) *Blocks {
	b := &Blocks{st: st, ev: o.Events, log: o.Logger, now: o.Now, byKey: map[string]Block{}, byDN: map[string]string{}}
	if b.ev == nil {
		b.ev = events.Discard
	}
	if b.log == nil {
		b.log = slog.Default()
	}
	if b.now == nil {
		b.now = time.Now
	}
	return b
}

// Load reads the blocks: the full records when the store is unlocked,
// the keys alone (each blocked without an end) while it is locked. When
// the records cannot be read, the keys still block and the error is
// returned.
func (b *Blocks) Load() error {
	byKey, byDN := map[string]Block{}, map[string]string{}
	keys, err := b.st.Keys(store.BucketBlocks)
	if err != nil {
		return fmt.Errorf("blocks: %w", err)
	}
	pending := func() {
		byKey, byDN = map[string]Block{}, map[string]string{}
		for _, k := range keys {
			byKey[k] = Block{Key: k, Pending: true}
		}
	}
	var loadErr error
	if b.st.Locked() {
		pending()
	} else {
		err := b.st.ForEach(store.BucketBlocks, func(k string, v []byte) error {
			var blk Block
			if err := json.Unmarshal(v, &blk); err != nil {
				return fmt.Errorf("record %s: %w", k, store.ErrCorrupted)
			}
			blk.Key = k
			byKey[k] = blk
			if blk.DN != "" {
				byDN[canonicalDN(blk.DN)] = k
			}
			return nil
		})
		if err != nil {
			pending()
			loadErr = fmt.Errorf("blocks: %w", err)
		}
	}
	b.mu.Lock()
	b.byKey, b.byDN = byKey, byDN
	b.mu.Unlock()
	return loadErr
}

// Blocked reports whether the account with this objectGUID ("" when the
// directory has none) or upstream DN is blocked now.
func (b *Blocks) Blocked(guid, dn string) bool {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.byKey) == 0 {
		return false
	}
	if blk, ok := b.byKey[AccountKey(guid, dn)]; ok && blk.Active(now) {
		return true
	}
	if guid != "" {
		if blk, ok := b.byKey[AccountKey("", dn)]; ok && blk.Active(now) {
			return true
		}
	}
	if dn == "" {
		return false
	}
	if k, ok := b.byDN[canonicalDN(dn)]; ok {
		blk := b.byKey[k]
		return blk.Active(now)
	}
	return false
}

// BlockedAccount reports whether an account of a directory copy is
// blocked now. An account keyed by the value of id_attribute is matched by
// its key alone: a DN given again to another account does not take the
// block of its former holder (SPEC §16.1). Any other account is matched
// as Blocked does.
func (b *Blocks) BlockedAccount(a *Account) bool {
	if a.ID == "" {
		return b.Blocked(a.GUID, a.DN)
	}
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	blk, ok := b.byKey[a.Key()]
	return ok && blk.Active(now)
}

// Any reports whether at least one block exists.
func (b *Blocks) Any() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.byKey) > 0
}

// List returns the blocks sorted by account; ErrLocked while the records
// cannot be read.
func (b *Blocks) List() ([]Block, error) {
	if b.st.Locked() {
		return nil, ErrLocked
	}
	b.mu.RLock()
	out := make([]Block, 0, len(b.byKey))
	for _, blk := range b.byKey {
		out = append(out, blk)
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Account != out[j].Account {
			return strings.ToLower(out[i].Account) < strings.ToLower(out[j].Account)
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// Find returns the block of a key, an account name or a DN.
func (b *Blocks) Find(id string) (Block, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if blk, ok := b.byKey[strings.ToLower(id)]; ok {
		return blk, true
	}
	if k, ok := b.byDN[canonicalDN(id)]; ok && strings.Contains(id, "=") {
		return b.byKey[k], true
	}
	var found []Block
	for _, blk := range b.byKey {
		if blk.Account != "" && strings.EqualFold(blk.Account, id) {
			found = append(found, blk)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return Block{}, false
}

// Set stores a new block and emits local_block_set. An existing block is
// not overwritten (ErrBlocked).
func (b *Blocks) Set(blk Block) error {
	blk.Reason = strings.TrimSpace(blk.Reason)
	if blk.Reason == "" {
		return ErrReason
	}
	if utf8.RuneCountInString(blk.Reason) > MaxReasonLen || !utf8.ValidString(blk.Reason) {
		return fmt.Errorf("%w: at most %d characters", ErrReason, MaxReasonLen)
	}
	now := b.now()
	if !blk.Until.IsZero() && !blk.Until.After(now) {
		return ErrUntil
	}
	if blk.Key == "" {
		return errors.New("blocks: empty account key")
	}
	blk.Created, blk.Pending = now.UTC().Truncate(time.Second), false
	if !blk.Until.IsZero() {
		blk.Until = blk.Until.UTC()
	}
	data, err := json.Marshal(blk)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.st.Locked() {
		return ErrLocked
	}
	if old, ok := b.byKey[blk.Key]; ok && old.Active(now) {
		return ErrBlocked
	}
	if err := b.st.Put(store.BucketBlocks, blk.Key, data); err != nil {
		return fmt.Errorf("blocks: %w", err)
	}
	b.byKey[blk.Key] = blk
	if blk.DN != "" {
		b.byDN[canonicalDN(blk.DN)] = blk.Key
	}
	b.emit(events.LocalBlockSet, blk, blk.By, blk.Source)
	b.log.Info("account blocked here", "account", blk.Account, "by", blk.By, "source", blk.Source)
	return nil
}

// Remove lifts the block of key and emits local_block_removed.
func (b *Blocks) Remove(key, by, source string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.removeLocked(key, by, source)
}

func (b *Blocks) removeLocked(key, by, source string) error {
	if b.st.Locked() {
		return ErrLocked
	}
	blk, ok := b.byKey[key]
	if !ok {
		return ErrNotBlocked
	}
	if err := b.st.Delete(store.BucketBlocks, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("blocks: %w", err)
	}
	delete(b.byKey, key)
	for dn, k := range b.byDN {
		if k == key {
			delete(b.byDN, dn)
		}
	}
	b.emit(events.LocalBlockRemoved, blk, by, source)
	b.log.Info("block removed", "account", blk.Account, "by", by, "source", source)
	return nil
}

// Forget deletes the block of key without an event: the account is
// anonymised and the planned deletion reports it (SPEC §27.5). It
// reports whether there was a block.
func (b *Blocks) Forget(key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.st.Locked() {
		return false, ErrLocked
	}
	if _, ok := b.byKey[key]; !ok {
		return false, nil
	}
	if err := b.st.Delete(store.BucketBlocks, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, fmt.Errorf("blocks: %w", err)
	}
	delete(b.byKey, key)
	for dn, k := range b.byDN {
		if k == key {
			delete(b.byDN, dn)
		}
	}
	return true, nil
}

// Sweep lifts the blocks whose end has passed (source = expiry). It does
// nothing while the store is locked: a pending block holds until the
// records are read.
func (b *Blocks) Sweep() int {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.st.Locked() {
		return 0
	}
	n := 0
	for k, blk := range b.byKey {
		if !blk.Active(now) {
			if err := b.removeLocked(k, "", SourceExpiry); err != nil {
				b.log.Warn("expired block not removed", "err", err)
				continue
			}
			n++
		}
	}
	return n
}

func (b *Blocks) emit(kind string, blk Block, by, source string) {
	data := map[string]any{"by": by, "reason": blk.Reason, "source": source, "until": nil}
	if !blk.Until.IsZero() {
		data["until"] = blk.Until.Format(time.RFC3339)
	}
	b.ev.Emit(events.Event{Event: kind, Level: events.LevelMedium, Account: blk.Account, Data: data})
}
