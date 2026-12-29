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
	"sync"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/signin"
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
	// Dir is the number of the directory in the list of keydirs.go, which
	// tells it from another one that gets its name; 0 when it is not known.
	Dir int `json:"dir,omitempty"`
	// Beside are the other directories of the time of a note of a version
	// before 0.119.3 (adopt).
	Beside []string `json:"beside,omitempty"`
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
	if o.Upstream != b.Upstream || o.Entry != b.Entry || o.DN != b.DN || o.Name != b.Name || !o.Gone.Equal(b.Gone) || o.Dir != b.Dir || !slices.Equal(o.Beside, b.Beside) {
		return false
	}
	x, y := o.Shared, b.Shared
	return x == y || x != nil && y != nil && x.Upstreams == y.Upstreams && slices.Equal(x.Names, y.Names) && x.Since.Equal(y.Since)
}

// people are the names of the people of the note and of one more, name of
// the directory up; with one login each stands with the directory.
func (o *keyOwner) people(up, name string) []string {
	names := []string{name}
	if o.Name != "" {
		names = append(names, o.Name)
	}
	if o.Shared != nil {
		names = append(names, o.Shared.Names...)
	}
	slices.Sort(names)
	if names = slices.Compact(names); len(names) > 1 || !o.known() && o.Shared == nil {
		return names
	}
	dirs := []string{up, o.Upstream}
	if o.Shared != nil && (!o.known() || o.Upstream == up) {
		dirs = append(dirs, o.Shared.Upstreams[:]...)
	}
	slices.Sort(dirs)
	dirs = slices.DeleteFunc(slices.Compact(dirs), func(dir string) bool { return dir == "" })
	if len(dirs) < 2 {
		return names
	}
	for i := range dirs {
		dirs[i] = name + " (" + dirs[i] + ")"
	}
	return dirs
}

// others are the other directories that a note of a former version names.
func (o *keyOwner) others() []string {
	if o.Shared == nil {
		return o.Beside
	}
	return append(slices.Clone(o.Beside), o.Shared.Upstreams[:]...)
}

// strangerTo reports whether the account a of the directory up is somebody
// else than the owner. The same entry is the same person. In the directory
// of the owner the key tells the person, or, once it got another name, the
// login or the DN does. In another directory it is somebody else, with the
// same login too, unless both name a server in common: one DN is one entry
// there. In a directory that may be the one of the owner the DN and the
// login together tell the person.
func (st *sharedState) strangerTo(o *keyOwner, up string, a *dirstate.Account) bool {
	sameDN, entries := o.DN == a.EntryKey(), o.Entry != "" && a.Entry != ""
	login := o.Name == "" || strings.EqualFold(o.Name, a.Name())
	dir, name := st.dirOf(o), st.ownerName(o)
	switch {
	case entries && o.Entry == a.Entry, name == up && o.Upstream == up:
		return false
	case name != "" && name != up:
		return !st.same[[2]string{name, up}] || !sameDN
	case entries:
		return true
	case name == up:
		return !sameDN && (o.Name == "" || !login)
	case dir == nil:
		return true
	case slices.Contains(dir.Maybe, st.dirID(up)):
		return !sameDN || !login
	}
	place := st.places[up]
	return !sameDN || !dir.near(&place)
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
	return w.st.ownerLabel(&o, up), o.known() && w.st.strangerTo(&o, up, a)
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
// and outsiders, left finds the owner of records without a note, and stays
// tells whether the note of a person who left at the time stays without
// records that give or refuse something.
func (w *keyView) judge(key string, more []ownedKey, left func(key string) (keyOwner, bool), stays func(key string, at time.Time) bool, now time.Time) (note *keyOwner, keeper *ownedKey) {
	o, noted := w.owners[key]
	recorded := w.recorded[key]
	people := w.people(key, more)
	switch {
	case len(people) > 1:
		if i := slices.IndexFunc(people, func(p ownedKey) bool { return o.known() && !w.st.strangerTo(&o, p.upstream, &p.acct) }); i >= 0 {
			sh := o.Shared
			o = w.st.owner(&people[i])
			o.Shared = sh
		}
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
		return o.gone(noted, recorded, func(at time.Time) bool { return stays(key, at) }, now), nil
	}
	p := &people[0]
	if noted && (!o.known() || w.st.strangerTo(&o, p.upstream, &p.acct)) {
		return &o, p
	}
	o = w.st.owner(p)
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
func (o keyOwner) gone(noted, recorded bool, stays func(at time.Time) bool, now time.Time) *keyOwner {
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
		if !stays(o.Gone) {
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
	// dir is the number of the directory of keeper; from is the name of the
	// one of the owner in the configuration, "" when it is not there.
	dir  int
	from string
	// unsure: the directory of keeper may be the one of the owner.
	unsure bool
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
	var dirs []keyDir
	if err == nil {
		dirs, err = s.loadDirs()
	}
	if err == nil {
		s.ran, err = s.v.st.Marks(dirsMark)
	}
	if err != nil {
		s.v.logger().Error("whose the account records are is not read: with several generic directories nobody gets them", "err", err)
		owners, dirs = nil, nil
	}
	s.owners, s.dirs, s.read = owners, dirs, err == nil
}

// saveOwners writes what changed between the notes and next, together with
// the list of the directories they name.
func (s *sharedKeys) saveOwners(next map[string]keyOwner, dirs []keyDir) error {
	puts, drops := map[string][]byte{}, []string(nil)
	if s.dirs == nil || !slices.EqualFunc(s.dirs, dirs, func(a, b keyDir) bool { return a.equal(&b) }) {
		raw, err := json.Marshal(dirs)
		if err != nil {
			return err
		}
		puts[dirsKey] = raw
	}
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

// keptTerm is how long the keys found in the sign-in history count without
// reading it again.
const keptTerm = time.Hour

// staysNoted tells whether the note of a person who left stays: for the term
// of the sign-in history at least, and while a record of any kind is under
// the key. The records are read when that is asked first, the sign-in
// history, which has the most of them, last.
func (s *sharedKeys) staysNoted(now time.Time) func(key string, at time.Time) bool {
	keep := s.v.historyTerm()
	records := sync.OnceValues(func() (map[string]bool, error) {
		return s.keysOf(func(b *accountBucket) bool { return b.name != store.BucketSigninHistory }, func(*accountBucket, accountRecord) bool { return true })
	})
	history := sync.OnceValues(func() (map[string]bool, error) {
		out := map[string]bool{}
		if s.v.history == nil {
			return out, nil
		}
		err := s.v.history.h.Each(signin.Query{All: true}, func(r *events.Record) bool { out[r.Key] = true; return true })
		if err == nil {
			s.history, s.historyAt = out, now
		}
		return out, err
	})
	return func(key string, at time.Time) bool {
		if now.Before(at.Add(keep)) {
			return true
		}
		if keys, err := records(); err != nil || keys[key] {
			return true
		}
		if age := now.Sub(s.historyAt); s.history[key] && age >= 0 && age < keptTerm {
			return true
		}
		keys, err := history()
		return err != nil || keys[key]
	}
}

// recordedKeys lists the keys of the generic directories with records that
// give something or keep somebody out: their names tell them.
func (s *sharedKeys) recordedKeys() (map[string]bool, error) {
	return s.keysOf(func(b *accountBucket) bool { return b.owner == nil }, (*accountBucket).counted)
}

// keysOf lists the keys of the records counted of the buckets of.
func (s *sharedKeys) keysOf(of func(b *accountBucket) bool, counted func(b *accountBucket, r accountRecord) bool) (map[string]bool, error) {
	out := map[string]bool{}
	for i := range accountBuckets {
		b := &accountBuckets[i]
		if !of(b) {
			continue
		}
		recs, err := b.records(s.v.st)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			if len(r.account) == keyLen && counted(b, r) {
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
	s.looked.Store(s.v.now().Unix())
	w := &keyView{st: st, owners: s.owners}
	w.hs, w.complete = s.holders(st)
	if s.v.st != nil && s.v.st.Locked() {
		s.ranLocked(st)
		w.complete = false
		return w, nil
	}
	if len(st.generic) == 0 && len(s.owners) == 0 {
		return w, nil
	}
	var err error
	if w.recorded, err = s.recordedKeys(); err != nil {
		s.v.logger().Warn("the keys of the account records not read", "err", err)
	}
	if s.read {
		s.follow(w)
	}
	if err != nil || !s.read {
		w.complete = false
		return w, nil
	}
	next, due := s.judge(w)
	dirs := inUse(w.st.dirs, next)
	if err := s.saveOwners(next, dirs); err != nil {
		s.v.logger().Warn("whose the account records are is not noted", "err", err)
		return w, nil
	}
	s.owners, s.dirs, w.owners = next, dirs, next
	s.noted()
	return w, due
}

// judge is keyView.judge of every key somebody has or that has records or a
// note.
func (s *sharedKeys) judge(w *keyView) (next map[string]keyOwner, due []awayCase) {
	now := s.v.now().UTC()
	more, left, stays := s.formerPeople(w), s.leavers(w.st), s.staysNoted(now)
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
		note, keeper := w.judge(key, more[key], left, stays, now)
		if note != nil {
			next[key] = *note
		}
		if keeper != nil {
			c := awayCase{key: key, owner: *note, keeper: *keeper, dir: w.st.dirID(keeper.upstream), from: w.st.ownerName(note)}
			if d := w.st.dirOf(note); d != nil {
				c.unsure = slices.Contains(d.Maybe, c.dir)
			}
			c.owner.Upstream = w.st.ownerLabel(note, keeper.upstream)
			due = append(due, c)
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
func (s *sharedKeys) leavers(st *sharedState) func(key string) (keyOwner, bool) {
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
		o.Dir = st.dirID(o.Upstream)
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
	s.outsideBy = map[string][]string{}
	for id, o := range s.outside {
		s.outsideBy[o.key] = append(s.outsideBy[o.key], id)
		people[o.key] = append(people[o.key], o.who)
	}
}

// noteOutside keeps such an account for the next look and names the
// directory of another one with the same key that an application asked about
// since the last look, if there is one.
func (s *sharedKeys) noteOutside(st *sharedState, up, key string, a *dirstate.Account) (other string) {
	now := s.v.now().UTC()
	id := up + "\x00" + a.EntryKey()
	s.foundMu.Lock()
	for _, one := range s.outsideBy[key] {
		if o, ok := s.outside[one]; ok && o.key == key && now.Sub(o.at) < sharedSeen && st.stranger(up, a, o.who.upstream, &o.who.acct) {
			other = o.who.upstream
		}
	}
	old, known := s.outside[id]
	if !known && len(s.outside) >= maxOutside {
		s.foundMu.Unlock()
		return other
	}
	if s.outside == nil {
		s.outside = map[string]outsider{}
	}
	s.outside[id] = outsider{key: key, at: now, who: ownedKey{upstream: up,
		acct: dirstate.Account{DN: a.DN, SAM: a.SAM, UPN: a.UPN, ID: a.ID, Entry: a.Entry}}}
	fresh := !known || old.key != key
	if fresh {
		if s.outsideBy == nil {
			s.outsideBy = map[string][]string{}
		}
		s.outsideBy[key] = append(s.outsideBy[key], id)
	}
	s.foundMu.Unlock()
	if fresh {
		s.soon()
	}
	return other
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
	owners := s.owners
	w, due := s.look(st)
	if !maps.EqualFunc(owners, s.owners, func(a, b keyOwner) bool { return a.equal(&b) }) {
		s.show(w)
	}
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
	w := s.view.Load()
	s.mu.Unlock()
	if w == nil {
		return
	}
	for i := range accts {
		a := &accts[i]
		key := former(a)
		o, ok := w.owners[key]
		if !ok || pairs[key] == "" || o.Shared == nil && !w.st.strangerTo(&o, up, a) {
			continue
		}
		delete(pairs, key)
		o.Upstream = w.st.ownerLabel(&o, up)
		common[key] = o.people(up, a.Name())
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
