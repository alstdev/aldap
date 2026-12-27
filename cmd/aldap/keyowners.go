package main

// This file: whose the records under a key of a kind = "generic" directory
// are (SPEC §16.1). The key is a value of an entry or its DN, and another
// person may get the same one later: from another directory, also after the
// owner of the records left. So the core notes with every key the entry that
// has it. Nobody of another directory gets the records under the key; once
// the copies of all directories say that the owner does not have it any
// more, the records leave it (keyMover.putAside), and the person who has
// the key now starts without any.

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/vdir"
)

// ownerPrefix names the notes in the settings: keyowner/<record key>.
const ownerPrefix = "keyowner/"

// maxOutside bounds sharedKeys.outside.
const maxOutside = 10000

// ownersSoon is how soon the notes follow an account that an application
// without a copy asked about.
const ownersSoon = time.Second

// keyOwner is the person whose records a key has.
type keyOwner struct {
	// Upstream is the directory of the person; "" when nobody can tell whose
	// the records are. Entry is dirstate.Account.Entry, DN Account.EntryKey.
	Upstream string `json:"upstream,omitempty"`
	Entry    string `json:"entry,omitempty"`
	DN       string `json:"dn,omitempty"`
	// Name is the account name; "" once the person left and the key has no
	// records.
	Name string `json:"name,omitempty"`
	// Gone is since when nobody has the key.
	Gone time.Time `json:"gone,omitzero"`
	// Shared: people of two directories were found to have the key. It holds
	// until all copies say that it is over.
	Shared *keyShare `json:"shared,omitempty"`
}

// keyShare are the people who had one key at the same time.
type keyShare struct {
	Upstreams [2]string `json:"upstreams"`
	Names     []string  `json:"names"`
	Since     time.Time `json:"since"`
}

func ownerOf(p *ownedKey) keyOwner {
	return keyOwner{Upstream: p.upstream, Entry: p.acct.Entry, DN: p.acct.EntryKey(), Name: p.acct.Name()}
}

// known reports whether it is known whose the records are.
func (o *keyOwner) known() bool { return o.Upstream != "" }

func (o *keyOwner) equal(b *keyOwner) bool {
	if o.Upstream != b.Upstream || o.Entry != b.Entry || o.DN != b.DN || o.Name != b.Name || !o.Gone.Equal(b.Gone) {
		return false
	}
	x, y := o.Shared, b.Shared
	return x == y || x != nil && y != nil && x.Upstreams == y.Upstreams && slices.Equal(x.Names, y.Names) && x.Since.Equal(y.Since)
}

// people are the names of the people of the note and one more.
func (o *keyOwner) people(name string) []string {
	names := []string{name}
	if o.Name != "" {
		names = append(names, o.Name)
	}
	if o.Shared != nil {
		names = append(names, o.Shared.Names...)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// strangerTo reports whether the account a of the directory up is somebody
// else than the owner. A directory that is not in the configuration any more
// got another name there or was replaced by another server: the person has the
// same login, or the same DN with nothing that tells another entry.
func (st *sharedState) strangerTo(o *keyOwner, up string, a *dirstate.Account) bool {
	sameDN := o.DN == a.EntryKey()
	switch {
	case o.Upstream == up, o.Entry != "" && o.Entry == a.Entry:
		return false
	case st.generic[o.Upstream]:
		return !st.same[[2]string{o.Upstream, up}] || !sameDN
	case o.Name != "" && strings.EqualFold(o.Name, a.Name()):
		return false
	}
	return !sameDN || o.Entry != "" && a.Entry != ""
}

// keyView is what one look at the directories tells of the record keys. The
// view in use is only read.
type keyView struct {
	st     *sharedState
	hs     []keyHolder
	owners map[string]keyOwner
	// recorded are the keys with records; nil while the store is locked.
	recorded map[string]bool
	// complete is false while a copy, the selection or the notes are not
	// read.
	complete bool
}

// with returns the view with one more holder.
func (w *keyView) with(h keyHolder) *keyView {
	out := *w
	out.hs = append(slices.Clip(w.hs), h)
	return &out
}

// other names the directory of somebody else who has the key of the account
// a of up, or whose records are under it.
func (w *keyView) other(up, key string, a *dirstate.Account) (string, bool) {
	if a.GUID != "" || key == "" {
		return "", false
	}
	if other, ok := w.st.other(up, key, a, w.hs); ok {
		return other, true
	}
	o, ok := w.owners[key]
	switch {
	case !ok:
		return "", false
	case o.Shared != nil && o.Shared.Upstreams[0] == up:
		return o.Shared.Upstreams[1], true
	case o.Shared != nil:
		return o.Shared.Upstreams[0], true
	}
	return o.Upstream, o.known() && w.st.strangerTo(&o, up, a)
}

// marks tells whether an account of up is kept from the records under its
// key: they are somebody else's, or, while not every copy is read, may be.
func (w *keyView) marks(up string) func(key string, a *dirstate.Account) bool {
	return func(key string, a *dirstate.Account) bool {
		_, ok := w.other(up, key, a)
		return ok || w.unsure(key, a)
	}
}

// unsure reports that a copy not read yet may have the person whose the
// records are.
func (w *keyView) unsure(key string, a *dirstate.Account) bool {
	if w.complete || !w.st.several {
		return false
	}
	_, noted := w.owners[key]
	return !noted && (a.Shared || w.recorded[key])
}

// people are the persons who have the key: those of the copies and of the
// selection, and more.
func (w *keyView) people(key string, more []ownedKey) []ownedKey {
	var out []ownedKey
	add := func(p ownedKey) {
		if !slices.ContainsFunc(out, func(b ownedKey) bool { return !w.st.stranger(p.upstream, &p.acct, b.upstream, &b.acct) }) {
			out = append(out, p)
		}
	}
	for i := range w.hs {
		if a, ok := w.hs[i].get(key); ok {
			add(ownedKey{upstream: w.hs[i].upstream, acct: a})
		}
	}
	for _, p := range more {
		add(p)
	}
	return out
}

// judge says whose the records under key are: note is the note to keep (nil:
// none), and keeper the person who has the key now when the records are
// somebody else's and have to leave it. more are the people of formerPeople
// and outsiders, left finds the owner of records without a note, and keep is
// how long the note of a person who left stays without records: the sign-in
// history names the key that long.
func (w *keyView) judge(key string, more []ownedKey, left func(key string) (keyOwner, bool), keep time.Duration, now time.Time) (note *keyOwner, keeper *ownedKey) {
	o, noted := w.owners[key]
	recorded := w.recorded[key]
	people := w.people(key, more)
	switch {
	case len(people) > 1:
		o.share(people, now)
		return &o, nil
	case !w.complete && (noted || recorded || len(people) == 0):
		if !noted {
			return nil, nil
		}
		return &o, nil
	case !noted && recorded:
		o, noted = left(key)
	}
	if len(people) == 0 {
		return o.gone(noted, recorded, keep, now), nil
	}
	p := &people[0]
	if noted && (!o.known() || w.st.strangerTo(&o, p.upstream, &p.acct)) {
		return &o, p
	}
	o = ownerOf(p)
	return &o, nil
}

// share notes that several people have the key.
func (o *keyOwner) share(people []ownedKey, now time.Time) {
	sh := keyShare{Upstreams: pairOf(people[0].upstream, people[1].upstream), Since: now}
	for i := range people {
		sh.Names = append(sh.Names, people[i].acct.Name())
	}
	slices.Sort(sh.Names)
	if o.Shared != nil {
		sh.Since = o.Shared.Since
	}
	o.Shared, o.Gone = &sh, time.Time{}
}

// gone is the note of a key nobody has; nil when none is needed.
func (o keyOwner) gone(noted, recorded bool, keep time.Duration, now time.Time) *keyOwner {
	if !noted {
		return nil
	}
	if o.known() {
		o.Shared = nil
	}
	if o.Gone.IsZero() {
		o.Gone = now.Truncate(time.Second)
	}
	if !recorded {
		if !now.Before(o.Gone.Add(keep)) {
			return nil
		}
		o.Name = ""
	}
	return &o
}

// awayCase is a key whose records leave it: they are the owner's, who does
// not have it any more, and keeper has it now.
type awayCase struct {
	key    string
	owner  keyOwner
	keeper ownedKey
}

// load reads the notes of an opened store and looks whose the records are,
// before anybody can use them.
func (s *sharedKeys) load() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadOwners()
	s.review()
}

// reload is load after the records moved.
func (s *sharedKeys) reload() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read = false
	s.loadOwners()
	s.review()
}

// loadOwners reads the notes once; the caller holds mu.
func (s *sharedKeys) loadOwners() {
	if s.read || s.v.st.Locked() {
		return
	}
	owners := map[string]keyOwner{}
	err := s.v.st.ForEachPrefix(store.BucketSettings, ownerPrefix, func(name string, raw []byte) error {
		var o keyOwner
		if err := json.Unmarshal(raw, &o); err != nil {
			return store.ErrCorrupted
		}
		owners[strings.TrimPrefix(name, ownerPrefix)] = o
		return nil
	})
	if err != nil {
		s.v.logger().Error("whose the account records are is not read: with several generic directories nobody gets them", "err", err)
		owners = nil
	}
	s.owners, s.read = owners, err == nil
}

// saveOwners writes what changed between the notes and next.
func (s *sharedKeys) saveOwners(next map[string]keyOwner) error {
	puts, drops := map[string][]byte{}, []string(nil)
	for key, o := range next {
		if old, ok := s.owners[key]; ok && old.equal(&o) {
			continue
		}
		raw, err := json.Marshal(o)
		if err != nil {
			return err
		}
		puts[ownerPrefix+key] = raw
	}
	for key := range s.owners {
		if _, ok := next[key]; !ok {
			drops = append(drops, ownerPrefix+key)
		}
	}
	if len(puts) == 0 && len(drops) == 0 {
		return nil
	}
	return s.v.st.Update(store.BucketSettings, puts, drops)
}

// recordedKeys lists the keys of the generic directories with records that
// give something or keep somebody out: their names tell them.
func (s *sharedKeys) recordedKeys() (map[string]bool, error) {
	out := map[string]bool{}
	for i := range accountBuckets {
		b := &accountBuckets[i]
		if b.owner != nil {
			continue
		}
		recs, err := b.records(s.v.st)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			if len(r.account) == keyLen && b.counted(r) {
				out[r.account] = true
			}
		}
	}
	return out, nil
}

// look reads what the directories and the store say now, brings the notes up
// to date with it and lists the keys whose records have to leave; the caller
// holds mu.
func (s *sharedKeys) look(st *sharedState) (*keyView, []awayCase) {
	w := &keyView{st: st, owners: s.owners}
	w.hs, w.complete = s.holders(st)
	if len(st.generic) == 0 && len(s.owners) == 0 {
		return w, nil
	}
	if s.v.st.Locked() {
		w.complete = false
		return w, nil
	}
	var err error
	if w.recorded, err = s.recordedKeys(); err != nil {
		s.v.logger().Warn("the keys of the account records not read", "err", err)
	}
	if err != nil || !s.read {
		w.complete = false
		return w, nil
	}
	next, due := s.judge(w)
	if err := s.saveOwners(next); err != nil {
		s.v.logger().Warn("whose the account records are is not noted", "err", err)
		return w, nil
	}
	s.owners, w.owners = next, next
	return w, due
}

// judge is keyView.judge of every key somebody has or that has records or a
// note.
func (s *sharedKeys) judge(w *keyView) (next map[string]keyOwner, due []awayCase) {
	now := s.v.now().UTC()
	more, left, keep := s.formerPeople(w), s.leavers(), s.v.historyTerm()
	s.outsiders(more, now)
	keys := maps.Clone(w.recorded)
	for key := range w.owners {
		keys[key] = true
	}
	for key := range more {
		keys[key] = true
	}
	s.eachHeld(w.st, func(_ string, a *dirstate.Account) {
		if key := a.OwnKey(); key != "" && a.GUID == "" {
			keys[key] = true
		}
	})
	next = make(map[string]keyOwner, len(keys))
	for key := range keys {
		note, keeper := w.judge(key, more[key], left, keep, now)
		if note != nil {
			next[key] = *note
		}
		if keeper != nil {
			due = append(due, awayCase{key: key, owner: *note, keeper: *keeper})
		}
	}
	slices.SortFunc(due, func(a, b awayCase) int { return strings.Compare(a.key, b.key) })
	return next, due
}

// eachHeld calls fn for every account of the copies and of the selection.
func (s *sharedKeys) eachHeld(st *sharedState, fn func(up string, a *dirstate.Account)) {
	for _, c := range st.copies {
		if data, _, ok := c.rep.Current(); ok {
			accts := vdir.ReplicaAccounts(data)
			for i := range accts {
				fn(c.upstream, &accts[i])
			}
		}
	}
	if st.adminUp == "" {
		return
	}
	if admins, err := s.v.fullSelection(); err == nil {
		for i := range admins {
			fn(st.adminUp, &admins[i].Account)
		}
	}
}

// formerPeople are the accounts whose records are still under a key they had
// before (KeyScheme.Moving, Respelling), by that key.
func (s *sharedKeys) formerPeople(w *keyView) map[string][]ownedKey {
	out := map[string][]ownedKey{}
	waits := map[string]bool{}
	for up := range w.st.generic {
		ks := s.v.keys.scheme(up)
		waits[up] = ks.Moving || ks.Respelling()
	}
	s.eachHeld(w.st, func(up string, a *dirstate.Account) {
		if !waits[up] {
			return
		}
		for _, key := range []string{a.PrevKey, dirstate.FormerDNKey(a.DN)} {
			if key != "" && w.recorded[key] {
				out[key] = append(out[key], ownedKey{upstream: up, acct: *a})
			}
		}
	})
	return out
}

// leavers finds the owner of records without a note, of a version before
// 0.115.0, by what the store tells of those who left: the record of lost
// access, else the block.
func (s *sharedKeys) leavers() func(key string) (keyOwner, bool) {
	var found map[string]keyOwner
	return func(key string) (keyOwner, bool) {
		if found == nil {
			found = map[string]keyOwner{}
			if list, err := s.v.blocks.List(); err == nil {
				for i := range list {
					if b := &list[i]; b.DN != "" && b.Upstream != "" {
						found[b.Key] = keyOwner{Upstream: b.Upstream, DN: dirstate.AccountKey("", b.DN), Name: b.Account}
					}
				}
			}
			if list, err := dirstate.ListLost(s.v.st); err == nil {
				for i := range list {
					if l := &list[i]; l.Apps && l.Upstream != "" && l.Account.GUID == "" {
						found[l.Key] = ownerOf(&ownedKey{upstream: l.Upstream, acct: l.Account})
					}
				}
			}
		}
		o, ok := found[key]
		return o, ok
	}
}

// outsider is an account an application without a copy asked about.
type outsider struct {
	key string
	who ownedKey
	at  time.Time
}

// outsiders adds to people the accounts that applications without a copy
// asked about within sharedSeen, by their keys.
func (s *sharedKeys) outsiders(people map[string][]ownedKey, now time.Time) {
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	maps.DeleteFunc(s.outside, func(_ string, o outsider) bool { return now.Sub(o.at) >= sharedSeen })
	for _, o := range s.outside {
		people[o.key] = append(people[o.key], o.who)
	}
}

// noteOutside keeps such an account for the next look.
func (s *sharedKeys) noteOutside(up, key string, a *dirstate.Account) {
	now := s.v.now().UTC()
	id := up + "\x00" + a.EntryKey()
	s.foundMu.Lock()
	old, known := s.outside[id]
	if !known && len(s.outside) >= maxOutside {
		s.foundMu.Unlock()
		return
	}
	if s.outside == nil {
		s.outside = map[string]outsider{}
	}
	s.outside[id] = outsider{key: key, at: now, who: ownedKey{upstream: up,
		acct: dirstate.Account{DN: a.DN, SAM: a.SAM, UPN: a.UPN, ID: a.ID, Entry: a.Entry}}}
	s.foundMu.Unlock()
	if !known || old.key != key {
		s.soon()
	}
}

// soon looks at the notes again in ownersSoon; one such look waits at a time.
func (s *sharedKeys) soon() {
	if !s.waiting.CompareAndSwap(false, true) {
		return
	}
	go func() {
		t := time.NewTimer(ownersSoon)
		defer t.Stop()
		select {
		case <-s.v.ctx.Done():
		case <-t.C:
			s.waiting.Store(false)
			s.v.keys.check()
		}
	}()
}

// due lists the keys whose records have to leave them now.
func (s *sharedKeys) due() []awayCase {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state.Load()
	if st == nil {
		return nil
	}
	_, due := s.look(st)
	return due
}

// notTheirs takes out of pairs, the former keys of the accounts of up and
// their new ones, those whose records are not theirs alone, and adds the
// people of such a key to common: the records go to nobody.
func (s *sharedKeys) notTheirs(up string, accts []dirstate.Account, former func(a *dirstate.Account) string, pairs map[string]string, common map[string][]string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	owners, st := s.owners, s.state.Load()
	s.mu.Unlock()
	if st == nil {
		return
	}
	for i := range accts {
		a := &accts[i]
		key := former(a)
		o, ok := owners[key]
		if !ok || pairs[key] == "" || o.Shared == nil && !st.strangerTo(&o, up, a) {
			continue
		}
		delete(pairs, key)
		common[key] = o.people(a.Name())
	}
}

// moveOwners gives the notes the keys their records move to with tx. A new
// key that has a note keeps it.
func moveOwners(tx *store.Tx, pairs map[string]string) error {
	for from, to := range pairs {
		raw, err := tx.Get(store.BucketSettings, ownerPrefix+from)
		if from == to || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.Get(store.BucketSettings, ownerPrefix+to); !errors.Is(err, store.ErrNotFound) {
			if err != nil {
				return err
			}
			continue
		}
		if err := tx.Put(store.BucketSettings, ownerPrefix+to, raw); err != nil {
			return err
		}
		if err := tx.Delete(store.BucketSettings, ownerPrefix+from); err != nil {
			return err
		}
	}
	return nil
}
