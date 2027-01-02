// Package dirstate keeps the state ALDAP holds about directory accounts.
// This file: ALDAP blocks (SPEC §17.4), an administrator's decision kept
// in the store that is stronger than the directory: a blocked account
// cannot bind, disappears from searches and from virtual group members.
//
// The record key of an account is made of the identifier its directory gave
// it (Account.Key). Record keys are readable while the store is locked, so the blocks hold from the
// start even when the second key half is not available yet: each key is
// then treated as blocked without an end until the records can be read.
package dirstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

// Store is the part of the encrypted store the blocks use.
type Store interface {
	Locked() bool
	Keys(bucket string) ([]string, error)
	Put(bucket, key string, value []byte) error
	PutMany(bucket string, records map[string][]byte) error
	Delete(bucket, key string) error
	Update(bucket string, puts map[string][]byte, deletes []string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
	ReadEach(bucket string, fn func(key string, value []byte) error) (unread []string, err error)
}

// Sources of a change (event data.source).
const (
	SourcePanel  = "panel"
	SourceAPI    = "api"
	SourceCLI    = "cli"
	SourceExpiry = "expiry"
	// SourceRestore: the block was made after the backup the store was
	// restored from, and the list of ended accesses brought it back.
	SourceRestore = "restore"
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
	// Key is the account key (Account.Key).
	Key string `json:"key"`
	// Account is the account name as the directory spells it
	// (sAMAccountName or uid); DN and Upstream are where it was found.
	Account  string `json:"account"`
	DN       string `json:"dn"`
	Upstream string `json:"upstream"`
	// ID is the identifier of the entry where the key does not give it back
	// (Account.ID): what the directory is asked about the entry by. "" in a
	// block of a version before 0.124.0.
	ID     string `json:"id,omitempty"`
	Reason string `json:"reason"`
	By     string `json:"by"`
	Source string `json:"source"`
	// Role is the role of who set it, admin or operator; "" in a block of
	// a version before 0.102.0 and in one a restore brought back.
	Role    string    `json:"role,omitempty"`
	Created time.Time `json:"created"`
	Until   time.Time `json:"until,omitzero"`
	// Left: the other records of the account are erased, and the block stays
	// only because a directory still has the entry (SPEC §50.2, rule 9).
	Left bool `json:"left,omitempty"`
	// Pending marks a key whose record cannot be read yet (store locked).
	Pending bool `json:"-"`
}

// Active reports whether the block holds at t.
func (b *Block) Active(t time.Time) bool { return b.Pending || b.Until.IsZero() || t.Before(b.Until) }

// outlasts reports whether the block ends after old; one without an end is
// the last of all. The list of ended accesses keeps whole seconds.
func (b *Block) outlasts(old *Block) bool {
	if old.Until.IsZero() {
		return false
	}
	return b.Until.IsZero() || b.Until.After(old.Until)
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
	// Changed is called after a block is set or lifted; it must not wait
	// for anything.
	Changed func()
}

// Blocks is the set of ALDAP blocks with an in-memory index; it is safe
// for concurrent use.
type Blocks struct {
	st  Store
	ev  events.Sink
	log *slog.Logger
	now func() time.Time
	// changed is Options.Changed.
	changed func()

	mu    sync.RWMutex
	byKey map[string]Block
	// named are the keys by the names the blocks show, in the form of Logins.
	named map[string][]string
}

// New returns the blocks of st; call Load before use.
func New(st Store, o Options) *Blocks {
	b := &Blocks{st: st, ev: o.Events, log: o.Logger, now: o.Now, changed: o.Changed, byKey: map[string]Block{}}
	if b.changed == nil {
		b.changed = func() {}
	}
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
	_, err := b.LoadWith(nil)
	return err
}

// LoadWith is Load with the blocks the list of ended accesses names and
// the store may lack (SPEC §42.12). While the store is locked their keys
// hold like the others; unlocked, a block the store does not hold now is
// written into it. All of them are in force from the moment the records
// are. It returns the blocks it wrote.
func (b *Blocks) LoadWith(ended []Block) ([]Block, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	byKey := map[string]Block{}
	keys, err := b.st.Keys(store.BucketBlocks)
	if err != nil {
		return nil, fmt.Errorf("blocks: %w", err)
	}
	pending := func() {
		byKey = map[string]Block{}
		for _, k := range keys {
			byKey[k] = Block{Key: k, Pending: true}
		}
		for i := range ended {
			byKey[ended[i].Key] = Block{Key: ended[i].Key, Pending: true}
		}
	}
	var added []Block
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
			return nil
		})
		if err == nil {
			added, err = b.repeat(byKey, ended)
		}
		if err != nil {
			pending()
			loadErr = fmt.Errorf("blocks: %w", err)
		}
	}
	b.byKey = byKey
	b.index()
	return added, loadErr
}

// repeat writes the blocks of ended that byKey does not hold now, or holds
// with an earlier end, and adds them to it. The caller holds mu.
func (b *Blocks) repeat(byKey map[string]Block, ended []Block) ([]Block, error) {
	now := b.now()
	puts := map[string][]byte{}
	var added []Block
	for _, blk := range ended {
		if !blk.Active(now) {
			continue
		}
		if old, ok := byKey[blk.Key]; ok {
			if old.Active(now) && !blk.outlasts(&old) {
				continue
			}
			// The account is the same; the reason was that of the other block.
			blk.Account, blk.DN, blk.Upstream, blk.ID = old.Account, old.DN, old.Upstream, old.ID
		}
		raw, err := json.Marshal(blk)
		if err != nil {
			return nil, err
		}
		puts[blk.Key], added = raw, append(added, blk)
	}
	if len(added) == 0 {
		return nil, nil
	}
	if err := b.st.PutMany(store.BucketBlocks, puts); err != nil {
		return nil, err
	}
	for i := range added {
		byKey[added[i].Key] = added[i]
	}
	return added, nil
}

// Nameless lists the keys of the blocks without an account name: the list
// of ended accesses knows the key alone.
func (b *Blocks) Nameless() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []string
	for k := range b.byKey {
		if blk := b.byKey[k]; !blk.Pending && blk.Account == "" {
			out = append(out, k)
		}
	}
	return out
}

// Describe gives the block of key the account a it is about.
func (b *Blocks) Describe(key, upstream string, a *Account) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	blk, ok := b.byKey[key]
	if !ok || blk.Pending || a.Name() == "" {
		return nil
	}
	blk.Account, blk.DN, blk.Upstream, blk.ID = a.Name(), a.DN, upstream, a.ID
	if err := b.put(blk); err != nil {
		return err
	}
	b.index()
	return nil
}

// put stores blk as it is; the caller holds mu.
func (b *Blocks) put(blk Block) error {
	raw, err := json.Marshal(blk)
	if err != nil {
		return err
	}
	if err := b.st.Put(store.BucketBlocks, blk.Key, raw); err != nil {
		return fmt.Errorf("blocks: %w", err)
	}
	b.byKey[blk.Key] = blk
	return nil
}

// Leave marks the block of key as the last record of its account.
func (b *Blocks) Leave(key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	blk, ok := b.byKey[key]
	if !ok || blk.Pending || blk.Left {
		return nil
	}
	blk.Left = true
	return b.put(blk)
}

// Left are the keys of the blocks that are the last records of their accounts.
func (b *Blocks) Left() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []string
	for key := range b.byKey {
		if b.byKey[key].Left {
			out = append(out, key)
		}
	}
	return out
}

// index names the blocks anew; the caller holds mu.
func (b *Blocks) index() {
	b.named = map[string][]string{}
	for key := range b.byKey {
		blk := b.byKey[key]
		for _, n := range []string{loginName(blk.Account), loginName(blk.DN)} {
			if n != "" && !slices.Contains(b.named[n], key) {
				b.named[n] = append(b.named[n], key)
			}
		}
	}
}

// Having are the keys of the blocks in force that show name, in the form of
// Logins, as the login or the DN: nobody has them by this name alone, but an
// entry that gets it is looked at (SPEC §50.3).
func (b *Blocks) Having(name string) []string {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []string
	for _, key := range b.named[name] {
		if _, ok := b.ofKey(key, now); ok {
			out = append(out, key)
		}
	}
	return out
}

// Active reports whether the account key has a block in force.
func (b *Blocks) Active(key string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.ofKey(key, b.now())
	return ok
}

// BlockedAccount reports whether an account is blocked now (Of).
func (b *Blocks) BlockedAccount(a *Account) bool {
	_, ok := b.Of(a)
	return ok
}

// Of returns the block of an account in force now: by its key, which an
// account that shares it with another entry has for this too (OwnKey).
func (b *Blocks) Of(a *Account) (Block, bool) {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.byKey) == 0 {
		return Block{}, false
	}
	return b.ofKey(a.OwnKey(), now)
}

// ofKey is the active block under key; the caller holds mu.
func (b *Blocks) ofKey(key string, now time.Time) (Block, bool) {
	blk, ok := b.byKey[key]
	if !ok || !blk.Active(now) {
		return Block{}, false
	}
	return blk, true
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

// Find returns the block of a record key.
func (b *Blocks) Find(key string) (Block, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	blk, ok := b.byKey[strings.ToLower(key)]
	return blk, ok
}

// Showing returns the blocks that show name as the account name or the DN of
// the person, sorted by the key. It is how the person was called when the
// block was set: somebody else may have the name now (SPEC §50.2, rule 7).
func (b *Blocks) Showing(name string) []Block {
	dn := ""
	if strings.Contains(name, "=") {
		dn = canonicalDN(name)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []Block
	for _, blk := range b.byKey {
		if blk.Account != "" && strings.EqualFold(blk.Account, name) || dn != "" && blk.DN != "" && canonicalDN(blk.DN) == dn {
			out = append(out, blk)
		}
	}
	slices.SortFunc(out, func(x, y Block) int { return strings.Compare(x.Key, y.Key) })
	return out
}

// Set stores a new block and emits local_block_set. An existing block is
// not overwritten (ErrBlocked).
func (b *Blocks) Set(blk Block) error { return b.set(blk, false) }

// Pass is Set for a block another entry of the same person has: it takes the
// place of a block that ends earlier. ErrBlocked: the account has one that
// lasts as long. When an administrator set either of the two, only one lifts
// the block that stays.
func (b *Blocks) Pass(blk Block) error { return b.set(blk, true) }

func (b *Blocks) set(blk Block, longer bool) error {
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.st.Locked() {
		return ErrLocked
	}
	if old, ok := b.byKey[blk.Key]; ok && old.Active(now) {
		switch {
		case !longer || old.Pending:
			return ErrBlocked
		case !blk.outlasts(&old):
			if old.Role == config.RoleOperator && blk.Role != config.RoleOperator {
				old.Role = blk.Role
				if err := b.put(old); err != nil {
					return err
				}
			}
			return ErrBlocked
		case old.Role != config.RoleOperator:
			blk.Role = old.Role
		}
	}
	if err := b.put(blk); err != nil {
		return err
	}
	b.index()
	b.changed()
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
	b.index()
	b.changed()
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
	b.index()
	b.changed()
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
