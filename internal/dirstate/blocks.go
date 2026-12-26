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
	PutMany(bucket string, records map[string][]byte) error
	Delete(bucket, key string) error
	Update(bucket string, puts map[string][]byte, deletes []string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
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
	// Key is the account key (AccountKey).
	Key string `json:"key"`
	// Account is the account name as the directory spells it
	// (sAMAccountName or uid); DN and Upstream are where it was found.
	Account  string `json:"account"`
	DN       string `json:"dn"`
	Upstream string `json:"upstream"`
	Reason   string `json:"reason"`
	By       string `json:"by"`
	Source   string `json:"source"`
	// Role is the role of who set it, admin or operator; "" in a block of
	// a version before 0.102.0 and in one a restore brought back.
	Role    string    `json:"role,omitempty"`
	Created time.Time `json:"created"`
	Until   time.Time `json:"until,omitzero"`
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

// FormerDNKey is the record key a former version (before 0.109.0) gave to
// an account with this DN, when it is another one than AccountKey gives now;
// "" otherwise. That version did not escape the values of the DN, so
// accounts with different DNs may share the key: records found under it are
// taken as those of one account only by the move of the records (SPEC
// §16.1), and a block or a lock under it refuses all of them.
func FormerDNKey(dn string) string {
	// Without a backslash every comma and plus joins two parts, and each
	// part has one equals sign: an additional one is in a value.
	if !strings.Contains(dn, `\`) && strings.Count(dn, "=") == 1+strings.Count(dn, ",")+strings.Count(dn, "+") {
		return ""
	}
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return ""
	}
	text, differs := p.FormerCanonical()
	if !differs {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.ToLower(text)))
	return hex.EncodeToString(sum[:])
}

// hashKeyLen is the length of a key made of a DN or of a value of
// id_attribute (hex SHA-256).
const hashKeyLen = 2 * sha256.Size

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
	// Unknown, with Moving, says that the store is locked and does not
	// tell how it keys the records: From is a guess, and a lock known by
	// its key alone may be of any account (Account.Unsure).
	Unknown bool
	// Former lists, separated by commas, the attributes of the schemes
	// before: records whose account was in no copy when they moved stayed
	// under those keys (Account.LeftKeys).
	Former string
	// OldText says that records keyed by a DN are still under the key a
	// former version gave it (FormerDNKey), where that is another one.
	OldText bool
	// Entries says that Attrs and Apply read what names an entry for good
	// (Account.Entry): a block and a lock are found by it when the entry gets
	// another DN.
	Entries bool
}

// entryAttrs are the attributes with which a directory other than Active
// Directory names an entry for good: entryUUID of RFC 4530, nsUniqueId of
// 389 Directory Server and ipaUniqueID of FreeIPA.
var entryAttrs = []string{"entryUUID", "nsUniqueId", "ipaUniqueID"}

// EntryID is Account.Entry of an entry with this value of one of
// entryAttrs: a hash, unlike every record key.
func EntryID(value string) string {
	sum := sha256.Sum256([]byte("entry\x00" + value))
	return hex.EncodeToString(sum[:])
}

// Respelling reports that the records of the accounts whose DN had another
// key in a former version wait for the move to the one of now, while the
// scheme itself stays.
func (k KeyScheme) Respelling() bool { return k.OldText && !k.Moving && k.Attr == "" }

// former are the attributes of Former the scheme does not use itself.
func (k KeyScheme) former() []string {
	var out []string
	for a := range strings.SplitSeq(k.Former, ",") {
		if a != "" && !strings.EqualFold(a, k.Attr) {
			out = append(out, a)
		}
	}
	return out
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
	if k.Entries {
		out = append(out, entryAttrs...)
	}
	return append(out, k.former()...)
}

// Apply sets ID, NoID, PrevKey, LeftKeys, Unsure, FormerUnknown and Entry of
// a kind = "generic" account from the values of its entry.
func (k KeyScheme) Apply(a *Account, values func(attr string) []string) {
	if k.Attr != "" {
		if v := values(k.Attr); len(v) == 1 && v[0] != "" {
			a.ID = v[0]
		} else {
			a.NoID = true
		}
	}
	for _, attr := range k.former() {
		if v := values(attr); len(v) == 1 && v[0] != "" {
			a.LeftKeys = append(a.LeftKeys, IDKey(v[0]))
		}
	}
	if k.Entries {
		for _, attr := range entryAttrs {
			if v := values(attr); len(v) == 1 && v[0] != "" {
				a.Entry = EntryID(v[0])
				break
			}
		}
	}
	if !k.Moving {
		return
	}
	a.Unsure = k.Unknown
	if k.From == "" {
		a.PrevKey = AccountKey("", a.DN)
		if key := FormerDNKey(a.DN); key != "" && k.OldText {
			a.PrevKey = key
		}
	} else if v := values(k.From); len(v) == 1 && v[0] != "" {
		a.PrevKey = IDKey(v[0])
	} else {
		a.FormerUnknown = true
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
	// Changed is called after a block is set or lifted; it must not wait
	// for anything.
	Changed func()
	// Noted lists the record keys noted for the entry of an account: its
	// block may be under one of them, while the entry has another DN now
	// (SPEC §16.1). Nil: none.
	Noted func(a *Account) []string
}

// Blocks is the set of ALDAP blocks with an in-memory index; it is safe
// for concurrent use.
type Blocks struct {
	st  Store
	ev  events.Sink
	log *slog.Logger
	now func() time.Time
	// changed and noted are Options.Changed and Options.Noted.
	changed func()
	noted   func(a *Account) []string

	mu    sync.RWMutex
	byKey map[string]Block
	byDN  map[string]string // canonical DN → key
	left  map[string]bool   // keys the last move left behind
}

// New returns the blocks of st; call Load before use.
func New(st Store, o Options) *Blocks {
	b := &Blocks{st: st, ev: o.Events, log: o.Logger, now: o.Now, changed: o.Changed, noted: o.Noted, byKey: map[string]Block{}, byDN: map[string]string{}}
	if b.changed == nil {
		b.changed = func() {}
	}
	if b.noted == nil {
		b.noted = func(*Account) []string { return nil }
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
	byKey, byDN := map[string]Block{}, map[string]string{}
	keys, err := b.st.Keys(store.BucketBlocks)
	if err != nil {
		return nil, fmt.Errorf("blocks: %w", err)
	}
	pending := func() {
		byKey, byDN = map[string]Block{}, map[string]string{}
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
			if blk.DN != "" {
				byDN[canonicalDN(blk.DN)] = k
			}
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
	b.byKey, b.byDN = byKey, byDN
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
			blk.Account, blk.DN, blk.Upstream = old.Account, old.DN, old.Upstream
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

// Describe gives the block of key the account it is about.
func (b *Blocks) Describe(key, account, dn, upstream string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	blk, ok := b.byKey[key]
	if !ok || blk.Pending || account == "" {
		return nil
	}
	blk.Account, blk.DN, blk.Upstream = account, dn, upstream
	raw, err := json.Marshal(blk)
	if err != nil {
		return err
	}
	if err := b.st.Put(store.BucketBlocks, key, raw); err != nil {
		return fmt.Errorf("blocks: %w", err)
	}
	b.byKey[key] = blk
	if dn != "" {
		b.byDN[canonicalDN(dn)] = key
	}
	return nil
}

// Follow gives the block under the record key from the present key, name and
// DN of its account, whose entry the directory renamed or moved (SPEC
// §16.1). When the account has a block there too, the one that ends later
// stays. It does nothing without such a block and emits no event: the
// account is blocked before and after.
func (b *Blocks) Follow(from string, a *Account) error {
	to := a.Key()
	b.mu.Lock()
	defer b.mu.Unlock()
	blk, ok := b.byKey[from]
	if !ok || blk.Pending || to == "" || to == from {
		return nil
	}
	if b.st.Locked() {
		return ErrLocked
	}
	blk.Key, blk.DN = to, a.DN
	if a.SAM != "" || a.UPN != "" {
		blk.Account = a.Name()
	}
	if old, ok := b.byKey[to]; ok && old.Active(b.now()) && !blk.outlasts(&old) {
		blk = old
	}
	raw, err := json.Marshal(blk)
	if err != nil {
		return err
	}
	if err := b.st.Update(store.BucketBlocks, map[string][]byte{to: raw}, []string{from}); err != nil {
		return fmt.Errorf("blocks: %w", err)
	}
	delete(b.byKey, from)
	for dn, k := range b.byDN {
		if k == from {
			delete(b.byDN, dn)
		}
	}
	b.byKey[to] = blk
	if blk.DN != "" {
		b.byDN[canonicalDN(blk.DN)] = to
	}
	b.changed()
	return nil
}

// Blocked reports whether the account with this objectGUID or, without
// one (""), this upstream DN is blocked now, for a caller that knows
// nothing more about it. A block kept under the value of id_attribute is
// found by the DN of its record; while the records cannot be read, an
// account known by its DN alone may be the one of any such block and is
// taken as blocked. Of knows the key and is exact.
func (b *Blocks) Blocked(guid, dn string) bool {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if _, ok := b.ofDN(guid, dn, now); ok {
		return true
	}
	_, ok := b.pendingUnknown()
	return ok && guid == ""
}

// BlockedAccount reports whether an account is blocked now (Of).
func (b *Blocks) BlockedAccount(a *Account) bool {
	_, ok := b.Of(a)
	return ok
}

// Of returns the block of an account in force now, looked for with all that
// its directory entry tells of its keys (KeyScheme.Apply). An account
// keyed by the value of id_attribute is matched by its key: a DN given
// again to another account does not take the block of its former holder
// (SPEC §16.1). While the records move to new keys the block may still be
// under the former one (PrevKey): both are looked at. A block that stayed
// under its former key, because the account was in no copy when the records
// moved, still holds by that key and by the DN (SetLeft). An account
// without the value (NoID) is known by its DN alone; any other one is keyed
// by objectGUID or DN. A block noted with the entry (Options.Noted) holds
// whatever DN the entry has now. While the records move, an account whose
// entry does not tell its former key any more (FormerUnknown) is found by
// the DN of the block. While the store is locked, a block known by its key
// alone holds for such an account, and for everybody when the store does
// not tell how the records are keyed (Unsure).
func (b *Blocks) Of(a *Account) (Block, bool) {
	now := b.now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.byKey) == 0 {
		return Block{}, false
	}
	blk, ok := b.of(a, now)
	if !ok && (a.Unsure || a.FormerUnknown) {
		return b.pendingUnknown()
	}
	return blk, ok
}

// of is Of for an account whose keys are known; the caller holds mu.
func (b *Blocks) of(a *Account, now time.Time) (Block, bool) {
	for _, k := range []string{a.PrevKey, a.LastKey} {
		if blk, ok := b.ofKey(k, now); ok && k != "" {
			return blk, true
		}
	}
	for _, k := range a.LeftKeys {
		if blk, ok := b.ofKey(k, now); ok && (blk.Pending || b.left[k]) {
			return blk, true
		}
	}
	for _, k := range b.noted(a) {
		if blk, ok := b.ofKey(k, now); ok {
			return blk, true
		}
	}
	if a.ID == "" {
		blk, ok := b.ofDN(a.GUID, a.DN, now)
		if !ok && a.NoID && !a.Shared {
			return b.pendingUnknown()
		}
		return blk, ok
	}
	if blk, ok := b.ofKey(a.OwnKey(), now); ok {
		return blk, true
	}
	if blk, ok := b.ofDNKeys(a.DN, now); ok {
		return blk, true
	}
	if len(b.left) > 0 || a.FormerUnknown {
		if k := b.byDN[canonicalDN(a.DN)]; b.left[k] || a.FormerUnknown {
			return b.ofKey(k, now)
		}
	}
	return Block{}, false
}

// SetLeft names the keys of the records that stayed under their former keys
// when the records of the accounts last moved (SPEC §16.1).
func (b *Blocks) SetLeft(keys []string) {
	left := make(map[string]bool, len(keys))
	for _, k := range keys {
		left[k] = true
	}
	b.mu.Lock()
	b.left = left
	b.mu.Unlock()
}

// ofKey is the active block under key; the caller holds mu.
func (b *Blocks) ofKey(key string, now time.Time) (Block, bool) {
	blk, ok := b.byKey[key]
	if !ok || !blk.Active(now) {
		return Block{}, false
	}
	return blk, true
}

// ofDNKeys is the active block under the key of the DN or under the one a
// former version gave it (FormerDNKey); the caller holds mu.
func (b *Blocks) ofDNKeys(dn string, now time.Time) (Block, bool) {
	if blk, ok := b.ofKey(AccountKey("", dn), now); ok {
		return blk, true
	}
	if key := FormerDNKey(dn); key != "" {
		return b.ofKey(key, now)
	}
	return Block{}, false
}

// ofDN is the active block of the objectGUID or the DN, or the one whose
// record names the DN; the caller holds mu.
func (b *Blocks) ofDN(guid, dn string, now time.Time) (Block, bool) {
	if len(b.byKey) == 0 {
		return Block{}, false
	}
	if guid != "" {
		if blk, ok := b.ofKey(AccountKey(guid, dn), now); ok {
			return blk, true
		}
	}
	if blk, ok := b.ofDNKeys(dn, now); ok {
		return blk, true
	}
	if dn == "" {
		return Block{}, false
	}
	k, ok := b.byDN[canonicalDN(dn)]
	if !ok {
		return Block{}, false
	}
	return b.ofKey(k, now)
}

// pendingUnknown is a block known by its key alone that may be the value of
// id_attribute: a hash, unlike the shorter objectGUID. The caller holds mu.
func (b *Blocks) pendingUnknown() (Block, bool) {
	for k := range b.byKey {
		if len(k) != hashKeyLen {
			continue
		}
		if blk := b.byKey[k]; blk.Pending {
			return blk, true
		}
	}
	return Block{}, false
}

// Unread reports whether a block is known by its key alone and may be of any
// account: the store is locked, and the key is a hash of a DN or of a value.
func (b *Blocks) Unread() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.pendingUnknown()
	return ok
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
	for dn, k := range b.byDN {
		if k == key {
			delete(b.byDN, dn)
		}
	}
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
	for dn, k := range b.byDN {
		if k == key {
			delete(b.byDN, dn)
		}
	}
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
