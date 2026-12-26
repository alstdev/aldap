package main

// This file: what keeps the blocks and the locks for inactivity with the
// people of a kind = "generic" directory whose DN is not theirs for good
// (SPEC §16.1). Next to the record the core notes what names the entry for
// good (dirstate.Account.Entry), so both hold after the directory renamed or
// moved the entry; a sync then moves them to the present key. A block whose
// entry the directory does not have any more and never named that way is
// told by an alert.

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/store"
)

// notePrefix names the notes: entrynote/<record key>/<mark>, where the mark
// is dirstate.Account.Entry or, of a block that stayed under a former key,
// the key of its DN. All of it stands in the key, which is readable while the
// store is locked: both parts are hashes.
const notePrefix = "entrynote/"

func noteKey(key, mark string) string { return notePrefix + key + "/" + mark }

// parseNote reads a key of noteKey.
func parseNote(name string) (key, mark string, ok bool) {
	rest, ok := strings.CutPrefix(name, notePrefix)
	if !ok {
		return "", "", false
	}
	key, mark, ok = strings.Cut(rest, "/")
	return key, mark, ok && key != "" && mark != ""
}

// entryNotes are the notes of the store in memory.
type entryNotes struct {
	mu     sync.RWMutex
	byMark map[string][]string // mark → record keys
	byKey  map[string][]string // record key → marks
}

// load takes the notes among the keys of the settings.
func (n *entryNotes) load(names []string) {
	byMark, byKey := map[string][]string{}, map[string][]string{}
	for _, name := range names {
		if key, mark, ok := parseNote(name); ok {
			byMark[mark], byKey[key] = append(byMark[mark], key), append(byKey[key], mark)
		}
	}
	n.mu.Lock()
	n.byMark, n.byKey = byMark, byKey
	n.mu.Unlock()
}

// marks are the marks noted for a record key.
func (n *entryNotes) marks(key string) []string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.byKey[key]
}

// all lists the record keys with notes.
func (n *entryNotes) all() []string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Collect(maps.Keys(n.byKey))
}

// entry lists the record keys noted for an entry (dirstate.Account.Entry).
func (n *entryNotes) entry(mark string) []string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.byMark[mark]
}

// of lists the record keys noted for the entry of an account.
func (n *entryNotes) of(a *dirstate.Account) []string {
	if a.GUID != "" {
		return nil
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	if len(n.byMark) == 0 {
		return nil
	}
	var out []string
	if a.Entry != "" {
		out = append(out, n.byMark[a.Entry]...)
	}
	return append(out, n.byMark[dirstate.AccountKey("", a.DN)]...)
}

// noted is dirstate.Options.Noted and vdir.Options.Noted.
func (k *keyMover) noted(a *dirstate.Account) []string {
	if k == nil {
		return nil
	}
	return k.notes.of(a)
}

// readNotes reads the notes; it needs only the keys of the settings.
func (k *keyMover) readNotes() {
	names, err := k.v.st.Keys(store.BucketSettings)
	if err != nil {
		k.v.logger().Error("the notes of renamed entries not read: a block holds under the DN it was set for", "err", err)
		return
	}
	k.notes.load(names)
}

// writeNotes adds and removes notes, given by their keys in the settings.
func (k *keyMover) writeNotes(add, drop []string) error {
	if len(add) == 0 && len(drop) == 0 {
		return nil
	}
	puts := make(map[string][]byte, len(add))
	for _, name := range add {
		puts[name] = []byte("{}")
	}
	if err := k.v.st.Update(store.BucketSettings, puts, drop); err != nil {
		return err
	}
	k.readNotes()
	return nil
}

// settle is vdir.Options.Settle: the former key of an account whose entry
// does not tell it any more is the one the last copy before had for its DN.
func (k *keyMover) settle(upstream string, a *dirstate.Account) {
	if k == nil || !a.FormerUnknown || a.LastKey != "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	a.LastKey = k.last[upstream][a.EntryKey()]
}

// remember takes the keys the accounts of a copy kept in the store had, for
// settle. The copy was read with the scheme keys.
func (k *keyMover) remember(upstream string, keys dirstate.KeyScheme, accts []dirstate.Account) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ku := k.ups[upstream]
	if ku == nil {
		return
	}
	if k.last[upstream] == nil {
		k.last[upstream] = make(map[string]string, len(accts))
	}
	for i := range accts {
		if key := lastKey(&accts[i], keys, ku.from); key != "" {
			k.last[upstream][accts[i].EntryKey()] = key
		}
	}
}

// lastKey is the key the records of an account of a copy have in the store,
// which keys them by the attribute from; "" when the copy does not tell it.
func lastKey(a *dirstate.Account, keys dirstate.KeyScheme, from string) string {
	present, former := keys.Attr == from, keys.Moving && keys.From == from
	if !keys.Entries { // a copy of a former version does not say its scheme
		former = a.PrevKey != ""
		present = !former
	}
	switch {
	case present && a.OwnKey() != "":
		return a.OwnKey()
	case former && a.PrevKey != "":
		return a.PrevKey
	case present || former:
		return a.LastKey
	}
	return ""
}

// heldKeys are the accounts the core keeps out itself: their blocks, and the
// keys with a lock for inactivity.
type heldKeys struct {
	blocks map[string]dirstate.Block
	locks  map[string]bool
}

// held lists them, of the directories other than Active Directory; ok is
// false while the records cannot be read.
func (k *keyMover) held() (h heldKeys, ok bool) {
	list, err := k.v.blocks.List()
	if err != nil {
		return h, false
	}
	h = heldKeys{blocks: map[string]dirstate.Block{}, locks: map[string]bool{}}
	for i := range list {
		if b := &list[i]; len(b.Key) == keyLen && !b.Pending {
			h.blocks[b.Key] = *b
		}
	}
	for key := range k.v.inactive.LockedKeys() {
		if len(key) == keyLen {
			h.locks[key] = true
		}
	}
	return h, true
}

// keyFinder finds the accounts of a directory in its copies and in the
// selection of administrators.
type keyFinder struct {
	key, entry func(string) (dirstate.Account, bool)
}

// goneBlock is a block whose entry the directory does not have.
type goneBlock struct {
	at      time.Time
	account string
}

// follow keeps the blocks and the locks of an upstream with the entries of
// its accounts: what names them is noted, and records of an entry that has
// another DN now move to its present key.
func (k *keyMover) follow(name string, scheme dirstate.KeyScheme, h heldKeys, src *keySource) {
	find, ready := src.find(name, scheme)
	if !ready {
		return
	}
	left := k.leftOf(name)
	var add []string
	lost := map[string]dirstate.Block{}
	note := func(key, mark string) {
		if mark != "" && !slices.Contains(k.notes.marks(key), mark) {
			add = append(add, noteKey(key, mark))
		}
	}
	for _, key := range sortedKeys(h.all()) {
		blk, blocked := h.blocks[key]
		if blocked && blk.Upstream != "" && blk.Upstream != name {
			continue
		}
		stayed := slices.Contains(left, key)
		if blocked && stayed && blk.DN != "" {
			note(key, dirstate.AccountKey("", blk.DN))
		}
		if a, ok := find.key(key); ok {
			if to, moved := k.renamed(key, find, true); moved {
				k.rekey(name, key, &to)
				continue
			}
			note(key, a.Entry)
			continue
		}
		if to, moved := k.renamed(key, find, false); moved {
			k.rekey(name, key, &to)
			continue
		}
		if blocked && blk.DN != "" && (scheme.Attr == "" || stayed) && !k.named(&blk) {
			lost[key] = blk
		}
	}
	add = append(add, k.lookUp(name, scheme, lost, src)...)
	if err := k.writeNotes(add, nil); err != nil {
		k.v.logger().Warn("what names the entries of the blocked accounts not noted", "upstream", name, "err", err)
	}
}

// leftOf lists the keys of the records of an upstream that stayed under a
// former key.
func (k *keyMover) leftOf(name string) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if ku := k.ups[name]; ku != nil {
		return ku.left
	}
	return nil
}

// all are the record keys of h.
func (h *heldKeys) all() map[string]bool {
	out := maps.Clone(h.locks)
	for key := range h.blocks {
		out[key] = true
	}
	return out
}

// named reports whether the entry of a block is noted by more than its DN.
func (k *keyMover) named(b *dirstate.Block) bool {
	dn := dirstate.AccountKey("", b.DN)
	return slices.ContainsFunc(k.notes.marks(b.Key), func(mark string) bool { return mark != dn })
}

// renamed returns the account whose entry is noted for a record key and has
// another key now. here says that an account has the record key itself: when
// it is one of the noted entries, nothing moved.
func (k *keyMover) renamed(key string, find keyFinder, here bool) (dirstate.Account, bool) {
	var out dirstate.Account
	found := false
	for _, mark := range k.notes.marks(key) {
		a, ok := find.entry(mark)
		if !ok || a.Key() == "" {
			continue
		}
		if here && a.Key() == key {
			return dirstate.Account{}, false
		}
		if a.Key() != key {
			out, found = a, true
		}
	}
	return out, found
}

// rekey moves the block and the locks under a record key to the present key
// of their account. The note of the new key is there first: at every moment
// the entry leads to its records.
func (k *keyMover) rekey(name, from string, a *dirstate.Account) {
	log := k.v.logger()
	to := a.Key()
	err := k.writeNotes([]string{noteKey(to, a.Entry)}, nil)
	if err == nil {
		err = k.v.blocks.Follow(from, a)
	}
	if err == nil {
		_, err = k.v.inactive.Follow(map[string]string{from: to})
	}
	if err != nil {
		log.Warn("the block or lock of an account whose entry was renamed not moved to its present key; it holds under the former one", "upstream", name, "account", a.Name(), "err", err)
		return
	}
	log.Info("an entry of the directory has another DN: the block or lock of its account moved with it", "upstream", name, "account", a.Name())
}

// lookUp asks the directory for the entries of the blocks lost, which no
// copy has and nothing but the DN names. It returns the notes of the entries
// that are there; a block without an entry gets an alert (blocksGone). An
// entry is asked for once in goneEvery.
func (k *keyMover) lookUp(name string, scheme dirstate.KeyScheme, lost map[string]dirstate.Block, src *keySource) []string {
	now := k.v.now()
	k.mu.Lock()
	ku := k.ups[name]
	if ku == nil {
		k.mu.Unlock()
		return nil
	}
	maps.DeleteFunc(ku.gone, func(key string, _ goneBlock) bool { _, ok := lost[key]; return !ok })
	maps.DeleteFunc(ku.asked, func(key string, _ time.Time) bool { _, ok := lost[key]; return !ok })
	var dns []string
	for _, key := range sortedKeys(lost) {
		if at, ok := ku.asked[key]; !ok || now.Sub(at) >= goneEvery || now.Before(at) {
			dns = append(dns, lost[key].DN)
		}
	}
	k.mu.Unlock()
	if len(lost) > 0 {
		k.later(goneEvery)
	}
	if len(dns) == 0 || src.at == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(k.v.ctx, accountLookupTimeout)
	defer cancel()
	accts, err := src.at(ctx, name, scheme, dns)
	if err != nil {
		if k.v.ctx.Err() == nil {
			k.v.logger().Debug("the entries of the blocked accounts not read", "upstream", name, "err", err)
		}
		return nil
	}
	there := map[string]string{} // the key of the DN → what names the entry
	for i := range accts {
		there[accts[i].EntryKey()] = accts[i].Entry
	}
	var add, told []string
	k.mu.Lock()
	for _, key := range sortedKeys(lost) {
		b := lost[key]
		if !slices.Contains(dns, b.DN) {
			continue
		}
		ku.asked[key] = now
		entry, ok := there[dirstate.AccountKey("", b.DN)]
		switch _, known := ku.gone[key]; {
		case ok:
			delete(ku.gone, key)
			if entry != "" {
				add = append(add, noteKey(key, entry))
			}
		case !known:
			ku.gone[key] = goneBlock{at: now, account: b.Account}
			told = append(told, b.Account)
		}
	}
	k.mu.Unlock()
	if len(told) > 0 {
		k.v.logger().Warn("blocked accounts have no entry in the directory under the DN of the block: if the entry was renamed, the block does not hold", "upstream", name, "accounts", told)
	}
	return add
}

// goneEvery is how often the directory is asked for the entry of a block
// that no copy has.
const goneEvery = time.Hour

// dropNotes removes the notes of records that are not there any more.
func (k *keyMover) dropNotes(h heldKeys) {
	var drop []string
	for _, key := range k.notes.all() {
		if _, ok := h.blocks[key]; ok || h.locks[key] {
			continue
		}
		for _, mark := range k.notes.marks(key) {
			drop = append(drop, noteKey(key, mark))
		}
	}
	if err := k.writeNotes(nil, drop); err != nil {
		k.v.logger().Warn("notes of lifted blocks not removed", "err", err)
	}
}

// later checks again after a while; one such check waits at a time.
func (k *keyMover) later(after time.Duration) {
	if !k.waiting.CompareAndSwap(false, true) {
		return
	}
	go func() {
		t := time.NewTimer(after)
		defer t.Stop()
		select {
		case <-k.v.ctx.Done():
		case <-t.C:
			k.waiting.Store(false)
			k.check()
		}
	}()
}
