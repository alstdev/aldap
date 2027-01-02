package main

// The model of the rules of SPEC §50.2 and §50.3 (SPEC §50.7): who gets whose
// records after any sequence of changes in the directories, in the
// configuration, in the copies and in the store. The directories, the copies
// and the records are small values of the model; what decides about a person is
// the code of the product, called as the sign-in and the synchronization call
// it: upstream.Person.Find, dirstate.Formers, dirstate.Missing, the
// dirstate.NameBook, dirstate.Account.Identify and keyPlaces.other. Every rule
// can be switched off, to show that it is needed.
//
//	not theirs  nobody gets a session or the records of another person
//	block       a block holds for its person
//	2FA         whoever has or had 2FA does not sign in with the password of
//	            the directory alone
//	waits       nobody who is known waits for a decision or is refused
//
// What the model leaves out has tests of its own: the selection of
// administrators (TestStage38o_AdminsPartly), the history of sign-ins
// (TestStage38f_*), an application without a copy (TestStage38o_NameAskedAnew),
// the locked store, a replica of a directory that is behind (TestHas) and a
// wrong decision of an administrator (TestStage38o_NameDecided).

import (
	"cmp"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// mRules are the rules in force.
type mRules uint8

const (
	// ruleEntry: the password goes to the entry with the identifier of the
	// person (§50.2, rule 5). Without it, to the DN of the copy.
	ruleEntry mRules = 1 << iota
	// ruleName: an account with a name of another one waits (§50.3).
	ruleName
	// ruleAsk: the directory says whether the other entry is there. Without it
	// the copies do.
	ruleAsk
	// ruleRename: an account that is known is looked at when it gets a name.
	ruleRename
	// ruleHad: whoever lost 2FA by its term starts with a link.
	ruleHad
	// rulePlaces: a key in two places is nobody's (§50.2, rule 6).
	rulePlaces
	// ruleKeyless: without an identifier there is no account (§50.2, rule 2).
	ruleKeyless
	// ruleStart: at the first start the name of a block of another key makes
	// an account wait.
	ruleStart
	allRules = 1<<iota - 1
)

var mRuleNames = map[mRules]string{ruleEntry: "the entry of the person", ruleName: "the name of another entry", ruleAsk: "the directory is asked",
	ruleRename: "a new name", ruleHad: "2FA that was", rulePlaces: "a key in two places", ruleKeyless: "no identifier", ruleStart: "the first start"}

// The servers and the sections of the configuration that name them.
const (
	mS1, mS2, mS3              = 0, 1, 2
	mA, mB, mZ, mC, mNone int8 = 0, 1, 2, 3, -1
)

var mSections = [4]string{"a", "b", "z", "c"}

const mBase = "dc=example,dc=org"

// mPerson is a real person: what no rule of the product reads.
type mPerson uint8

const (
	alice mPerson = iota + 1 // has 2FA and a password of Insigno
	other                    // of the directory s2, with the login alice
	carol                    // blocked
	mallory
	newcomer
)

// mEntry is an entry of a directory. id is the last octet of its entryUUID.
type mEntry struct {
	who      mPerson
	login    string
	id       string
	hidden   bool // the service account does not read the identifier
	disabled bool
	acct     dirstate.Account
	key      string
	read     upstream.Entry
}

// mBorn is who an identifier was given to when its entry was made.
var mBorn = map[string]mPerson{"11": alice, "15": carol, "22": other, "61": alice, "65": carol, "99": newcomer, "75": carol, "81": alice, "85": carol}

var mIDs = slices.Sorted(maps.Keys(mBorn))

// mTable numbers the values the model meets, so that a state is a few bytes.
type mTable struct {
	mu      sync.RWMutex
	entries []*mEntry
	byValue map[[3]string]byte
	keys    map[string]int // record key → its number in mIDs
	places  map[[4]int8]*keyPlaces
}

func newTable() *mTable {
	m := &mTable{byValue: map[[3]string]byte{}, keys: map[string]int{}, places: map[[4]int8]*keyPlaces{}}
	for i, id := range mIDs {
		m.keys[identity.UUIDKey(mUUID(id))] = i
	}
	return m
}

func mUUID(id string) string { return "0a1b2c3d-0000-4000-8000-0000000000" + id }

// entry returns the number of an entry with these values.
func (m *mTable) entry(who mPerson, login, id string, hidden, disabled bool) byte {
	v := [3]string{login, id, fmt.Sprint(who, hidden, disabled)}
	m.mu.RLock()
	n, ok := m.byValue[v]
	m.mu.RUnlock()
	if ok {
		return n
	}
	e := &mEntry{who: who, login: login, id: id, hidden: hidden, disabled: disabled}
	dn := "cn=" + login + "," + mBase
	attrs := map[string][]string{}
	if !hidden {
		attrs[strings.ToLower(identity.AttrUUID)] = []string{mUUID(id)}
	}
	e.read = upstream.Entry{DN: dn, Attrs: attrs}
	e.acct = mAccount(&e.read, login)
	e.key = e.acct.Key()
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, ok := m.byValue[v]; ok {
		return n
	}
	n = byte(len(m.entries))
	m.entries = append(m.entries, e)
	m.byValue[v] = n
	return n
}

// mAccount is the account of an entry as a search of the product makes it.
func mAccount(e *upstream.Entry, login string) dirstate.Account {
	a := dirstate.Account{SAM: login, DN: e.DN, UAC: 0x200}
	a.Identify(identity.UUID, e.Get)
	return a
}

func (m *mTable) at(n byte) *mEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.entries[n]
}

// placesOf is what the product makes of a configuration.
func (m *mTable) placesOf(cfg [4]int8) *keyPlaces {
	m.mu.RLock()
	st := m.places[cfg]
	m.mu.RUnlock()
	if st != nil {
		return st
	}
	c := &config.Config{Upstreams: map[string]*config.Upstream{}}
	c.Server.Mode = "vault"
	for s, h := range cfg {
		if h != mNone {
			c.Upstreams[mSections[s]] = &config.Upstream{Servers: []string{fmt.Sprintf("ldaps://dc%d.example.org", h)}, BaseDN: mBase}
		}
	}
	st = keyPlacesOf(c, nil)
	m.mu.Lock()
	m.places[cfg] = st
	m.mu.Unlock()
	return st
}

// mRecord is what the store has under a key.
type mRecord struct{ tfa, had, block bool }

func (r mRecord) any() bool { return r.tfa || r.had || r.block }

// mStore is what the core keeps: the records, the names and who waits.
type mStore struct {
	rec [9]mRecord
	// waits are, by key, the keys whose names it has; unasked those of them
	// the directory was not asked about.
	waits, unasked [9]uint16
	book           *dirstate.NameBook
	// bookSum stands for the book in the value of a state.
	bookSum string
	// named are, by key, the logins the core was told, as the model counts
	// them: bits of mLogins.
	named [9]uint8
}

var mLogins = []string{"alice", "alice2", "carol", "carol2", "tmp", "mallory"}

// mWorld is a state. It is a value: the strings and the books in it are
// replaced, never changed.
type mWorld struct {
	srv  [3]string // the entries of the servers by their numbers, sorted
	cfg  [4]int8   // the server of each section, mNone without one
	read [4]bool   // the section has a copy
	copy [4]string
	mStore
	saved *mStore
	trail *mStep
}

// mStep is how a state was reached.
type mStep struct {
	name string
	prev *mStep
}

func (s *mStep) String() string {
	var out []string
	for ; s != nil; s = s.prev {
		out = append(out, s.name)
	}
	if len(out) == 0 {
		return "the start"
	}
	slices.Reverse(out)
	return strings.Join(out, " → ")
}

// model is a table with the rules in force.
type model struct {
	*mTable
	on mRules
}

func (m *model) has(r mRules) bool { return m.on&r != 0 }

// mMemory is the dirstate.Memory of a state. blocks alone are read at the
// first start, like blockMemory.
type mMemory struct {
	m          *model
	st         *mStore
	blocksOnly bool
}

func (x mMemory) Names(key string) ([]string, bool) {
	if x.blocksOnly {
		return nil, false
	}
	return x.st.book.Names(key)
}

// Having: a block shows the names its person had when it was set.
func (x mMemory) Having(name string) []string {
	var out []string
	if !x.blocksOnly {
		out = x.st.book.Having(name)
	}
	for i, r := range x.st.rec {
		if r.block && mBorn[mIDs[i]] == carol && (name == "carol" || name == "cn=carol,"+mBase) {
			if k := identity.UUIDKey(mUUID(mIDs[i])); !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

func (x mMemory) Recorded(key string) bool {
	r := x.st.rec[x.m.keys[key]]
	return r.block || !x.blocksOnly && r.any()
}

func (x mMemory) Decided(key, former string) bool {
	return !x.blocksOnly && x.st.book.Decided(key, former)
}

// note remembers the names of accounts.
func (m *model) note(st *mStore, es []*mEntry) {
	st.book = st.book.Clone()
	for _, e := range es {
		st.book.Note(&e.acct, time.Time{})
		st.named[m.keys[e.key]] |= 1 << slices.Index(mLogins, e.login)
	}
	m.sum(st)
}

func (m *model) sum(st *mStore) {
	var b strings.Builder
	for _, id := range mIDs {
		key := identity.UUIDKey(mUUID(id))
		names, ok := st.book.Names(key)
		if !ok {
			continue
		}
		slices.Sort(names)
		b.WriteString(id)
		for _, n := range names {
			if !strings.Contains(n, "=") { // the DN is made of the login
				b.WriteString(" " + n)
			}
		}
		for _, f := range mIDs {
			if st.book.Decided(key, identity.UUIDKey(mUUID(f))) {
				b.WriteString("!" + f)
			}
		}
		b.WriteByte(';')
	}
	st.bookSum = b.String()
}

// asked is the directory h asked about the entry with a key: by the key, so a
// disabled one is there.
func (m *model) asked(w *mWorld, h int8) func(key string) (bool, error) {
	return func(key string) (bool, error) {
		if m.has(ruleAsk) {
			return m.holds(w.srv[h], key), nil
		}
		for s := range w.copy {
			if w.read[s] && m.holds(w.copy[s], key) {
				return true, nil
			}
		}
		return false, nil
	}
}

func (m *model) holds(list, key string) bool {
	for i := range len(list) {
		if e := m.at(list[i]); e.key == key {
			return true
		}
	}
	return false
}

// formers is who an account of the directory h waits because of.
func (m *model) formers(w *mWorld, h int8, a *dirstate.Account) []dirstate.Former {
	if !m.has(ruleName) {
		return nil
	}
	if _, known := w.book.Names(a.Key()); known && !m.has(ruleRename) {
		return nil
	}
	of, _ := dirstate.Missing(dirstate.Formers(a, mMemory{m: m, st: &w.mStore}), m.asked(w, h))
	return of
}

// sync reads the copy of a section and looks at its people like
// nameWatch.sweep.
func (m *model) sync(w *mWorld, s int8) {
	h := w.cfg[s]
	if h == mNone {
		return
	}
	var list []byte
	var es []*mEntry
	for i := range len(w.srv[h]) {
		n := w.srv[h][i]
		if e := m.at(n); !e.disabled {
			list = append(list, n)
			if e.key != "" {
				es = append(es, e)
			}
		}
	}
	w.read[s], w.copy[s] = true, string(list)
	found := make([][]dirstate.Former, len(es))
	for i, e := range es {
		found[i] = m.formers(w, h, &e.acct)
	}
	for i, e := range es {
		k := m.keys[e.key]
		for f := range mIDs { // askAgain
			if bit := uint16(1) << f; w.unasked[k]&bit != 0 {
				w.unasked[k] &^= bit
				if ok, _ := m.asked(w, h)(identity.UUIDKey(mUUID(mIDs[f]))); ok {
					w.waits[k] &^= bit
				}
			}
		}
		for _, f := range found[i] {
			w.waits[k] |= 1 << m.keys[f.Key]
		}
	}
	m.note(&w.mStore, es)
}

// start is the first start with the rules: the people of the copies of the
// version before are known, like nameWatch.start.
func (m *model) start(w *mWorld) {
	w.book = dirstate.NewNameBook()
	var es []*mEntry
	for s, h := range w.cfg {
		if h == mNone {
			continue
		}
		w.read[s], w.copy[s] = true, w.srv[h]
		for i := range len(w.srv[h]) {
			e := m.at(w.srv[h][i])
			es = append(es, e)
			if !m.has(ruleName) || !m.has(ruleStart) {
				continue
			}
			k := m.keys[e.key]
			for _, f := range dirstate.Formers(&e.acct, mMemory{m: m, st: &w.mStore, blocksOnly: true}) {
				w.waits[k] |= 1 << m.keys[f]
				w.unasked[k] |= 1 << m.keys[f]
			}
		}
	}
	m.note(&w.mStore, es)
}

// closed reports whether an account of the copy of a section has no access.
func (m *model) closed(w *mWorld, s int, e *mEntry) bool {
	if e.acct.NoID {
		return m.has(ruleKeyless)
	}
	if m.has(rulePlaces) {
		st := m.placesOf(w.cfg)
		if _, twice := st.other(mSections[s], e.key, m.holders(w)); twice {
			return true
		}
	}
	return w.waits[m.keys[e.key]] != 0
}

// holders are the copies as the places of keys.
func (m *model) holders(w *mWorld) []keyHolder {
	hs := make([]keyHolder, 0, len(w.copy))
	for s := range w.copy {
		if !w.read[s] {
			continue
		}
		list := w.copy[s]
		count := func(key string) (n int) {
			for i := range len(list) {
				if m.at(list[i]).key == key {
					n++
				}
			}
			return n
		}
		hs = append(hs, keyHolder{upstream: mSections[s],
			get:      func(key string) (dirstate.Account, bool) { return dirstate.Account{}, count(key) > 0 },
			repeated: func(key string) bool { return count(key) > 1 }})
	}
	return hs
}

// accepted is the entry of the directory h the password is checked with for an
// account of a copy; nil when it is sent nowhere or refused.
func (m *model) accepted(w *mWorld, h int8, e *mEntry) *mEntry {
	live := w.srv[h]
	byDN := func(dn string) *mEntry {
		for i := range len(live) {
			if x := m.at(live[i]); strings.EqualFold(x.read.DN, dn) {
				return x
			}
		}
		return nil
	}
	if !m.has(ruleEntry) || e.acct.NoID {
		if x := byDN(e.read.DN); x != nil && !x.disabled {
			return x
		}
		return nil
	}
	p := upstream.Person{Scheme: identity.UUID, ID: e.acct.ID, DN: e.acct.DN, Bases: []string{mBase}}
	found, err := p.Find(func(req upstream.SearchRequest) ([]upstream.Entry, error) {
		if req.Scope == upstream.ScopeBase {
			if x := byDN(req.Base); x != nil {
				return []upstream.Entry{x.read}, nil
			}
			return nil, nil
		}
		var out []upstream.Entry
		for i := range len(live) {
			x := m.at(live[i])
			if req.Filter.Kind != ldapfilter.Equality || !slices.Contains(x.read.Get(req.Filter.Attr), req.Filter.Value) {
				continue
			}
			if x.who != e.who { // the worst order: the wrong one first
				out = slices.Insert(out, 0, x.read)
			} else {
				out = append(out, x.read)
			}
		}
		return out, nil
	})
	if err != nil {
		return nil
	}
	x := byDN(found.DN)
	// What vdir looks at before it sends the password: the entry it read.
	if x.disabled || len(m.formers(w, h, &x.acct)) > 0 {
		return nil
	}
	return x
}

// broken says what the sessions of a state break; "" for nothing.
func (m *model) broken(w *mWorld) (rule, text string) {
	for s := range w.copy {
		if !w.read[s] {
			continue
		}
		for i := range len(w.copy[s]) {
			e := m.at(w.copy[s][i])
			if m.closed(w, s, e) {
				if m.ofOld(w, e) {
					return "waits", fmt.Sprintf("the person %d, known from the start, waits in %s", e.who, mSections[s])
				}
				continue
			}
			var r mRecord
			if !e.hidden {
				r = w.rec[m.keys[e.key]]
				if r.any() && mBorn[e.id] != e.who {
					return "not theirs", fmt.Sprintf("the records of %d are those of %d in %s", mBorn[e.id], e.who, mSections[s])
				}
				if r.had && !r.tfa && m.has(ruleHad) {
					continue // a link alone opens the account
				}
			}
			x := m.accepted(w, w.cfg[s], e)
			if x == nil {
				if m.ofOld(w, e) && m.there(w, w.cfg[s], e) {
					return "waits", fmt.Sprintf("the person %d, known from the start, is refused in %s", e.who, mSections[s])
				}
				continue
			}
			if x.who != e.who {
				return "not theirs", fmt.Sprintf("%d signs in as %d in %s", x.who, e.who, mSections[s])
			}
			for q, z := range w.rec {
				if !z.any() || mBorn[mIDs[q]] != x.who || !m.recognized(w, q, x, e) {
					continue
				}
				if z.block && !r.block {
					return "block", fmt.Sprintf("the blocked %d signs in to %s", x.who, mSections[s])
				}
				if z.had && !r.tfa {
					return "2FA", fmt.Sprintf("%d signs in to %s without 2FA", x.who, mSections[s])
				}
			}
		}
	}
	return "", ""
}

// mKnown are the identifiers of the people known from the start.
var mKnown = map[string]mPerson{"11": alice, "15": carol, "22": other}

// ofOld reports whether an account is of somebody known from the start, whose
// identifier stands at no other entry.
func (m *model) ofOld(w *mWorld, e *mEntry) bool {
	if e.hidden || mKnown[e.id] != e.who {
		return false
	}
	server := mNone
	for s, h := range w.cfg {
		n := 0
		for i := range len(w.copy[s]) {
			if m.at(w.copy[s][i]).key == e.key {
				n++
			}
		}
		if n > 1 || n == 1 && server != mNone && server != h {
			return false
		}
		if n == 1 {
			server = h
		}
	}
	return true
}

// there reports whether the directory h has the entry of an account alone with
// its identifier, and lets it in.
func (m *model) there(w *mWorld, h int8, e *mEntry) bool {
	n := 0
	for i := range len(w.srv[h]) {
		if x := m.at(w.srv[h][i]); x.key == e.key {
			if n++; x.disabled {
				return false
			}
		}
	}
	return n == 1
}

// recognized reports whether the core can tell that the entry x, of an account
// e of a copy, is of the person with the records q: by the key or by a name.
func (m *model) recognized(w *mWorld, q int, x, e *mEntry) bool {
	return x.id == mIDs[q] && !x.hidden || e.id == mIDs[q] && !e.hidden || w.named[q]&(1<<slices.Index(mLogins, x.login)) != 0
}

// forged reports the boundary of trust (§50.2, rule 11): an entry has the
// identifier of somebody whom the core does not see any more. Only who runs a
// connected directory can do that.
func (m *model) forged(w *mWorld) bool {
	var of []string
	lists := slices.Concat(w.srv[:], w.copy[:])
	for _, list := range lists {
		for i := range len(list) {
			if e := m.at(list[i]); mBorn[e.id] != e.who {
				of = append(of, e.id)
			}
		}
	}
	if len(of) == 0 {
		return false
	}
	seen := []string{w.srv[mS1]}
	for s, h := range w.cfg {
		if h == mS1 && w.read[s] {
			seen = append(seen, w.copy[s])
		}
	}
	for _, id := range of {
		for _, list := range seen {
			if len(seen) < 2 || !slices.ContainsFunc([]byte(list), func(n byte) bool {
				e := m.at(n)
				return e.id == id && e.who == mBorn[id] && !e.hidden && !e.disabled
			}) {
				return true
			}
		}
	}
	return false
}

func sorted(list []byte) string {
	slices.Sort(list)
	return string(list)
}

// edit replaces the entries of the server h: f returns the new one, and false
// to delete it.
func (m *model) edit(w *mWorld, h int, f func(e mEntry) (mEntry, bool)) {
	var out []byte
	for i := range len(w.srv[h]) {
		if e, ok := f(*m.at(w.srv[h][i])); ok {
			out = append(out, m.entry(e.who, e.login, e.id, e.hidden, e.disabled))
		}
	}
	w.srv[h] = sorted(out)
}

// of changes the entry of a person in the directory s1.
func (m *model) of(who mPerson, f func(e *mEntry)) func(*mWorld) {
	return func(w *mWorld) {
		m.edit(w, mS1, func(e mEntry) (mEntry, bool) {
			if e.who == who {
				f(&e)
			}
			return e, true
		})
	}
}

// put adds an entry, where no other one has its login or its identifier.
func (m *model) put(h int, who mPerson, login, id string) func(*mWorld) {
	return func(w *mWorld) {
		for i := range len(w.srv[h]) {
			if e := m.at(w.srv[h][i]); e.login == login || e.id == id {
				return
			}
		}
		w.srv[h] = sorted(append([]byte(w.srv[h]), m.entry(who, login, id, false, false)))
	}
}

func (w *mWorld) section(s, h int8) {
	w.cfg[s], w.read[s], w.copy[s] = h, false, ""
}

func (w *mWorld) remove(s int8) {
	left := 0
	for _, h := range w.cfg {
		if h != mNone {
			left++
		}
	}
	if left > 1 {
		w.section(s, mNone)
	}
}

// mAction is one change.
type mAction struct {
	name string
	do   func(*mWorld)
}

func (m *model) actions() []mAction {
	rename := func(who mPerson, login string) func(*mWorld) { return m.of(who, func(e *mEntry) { e.login = login }) }
	sync := func(s int8) func(*mWorld) { return func(w *mWorld) { m.sync(w, s) } }
	hide := func(hidden bool) func(*mWorld) {
		return func(w *mWorld) {
			m.edit(w, mS1, func(e mEntry) (mEntry, bool) { e.hidden = hidden; return e, true })
		}
	}
	return []mAction{
		{"sync A", sync(mA)}, {"sync B", sync(mB)}, {"sync Z", sync(mZ)}, {"sync C", sync(mC)},
		{"remove A", func(w *mWorld) { w.remove(mA) }},
		{"remove B", func(w *mWorld) { w.remove(mB) }},
		{"add A", func(w *mWorld) {
			if w.cfg[mA] == mNone {
				w.section(mA, mS1)
			}
		}},
		{"A and B change their names", func(w *mWorld) {
			if a, b := w.cfg[mA], w.cfg[mB]; a != mNone && b != mNone {
				w.section(mA, b)
				w.section(mB, a)
			}
		}},
		{"a rebuilt directory C instead of A", func(w *mWorld) {
			for s, h := range w.cfg {
				if h == mS1 {
					w.section(int8(s), mNone)
				}
			}
			if w.cfg[mC] == mNone {
				w.section(mC, mS3)
			}
		}},
		{"A is rebuilt", func(w *mWorld) {
			if w.cfg[mA] == mS1 {
				w.section(mA, mS3)
			}
		}},
		{"alice is renamed", rename(alice, "alice2")},
		{"carol is renamed", rename(carol, "carol2")},
		{"carol is renamed back", rename(carol, "carol")},
		{"alice leaves", func(w *mWorld) {
			m.edit(w, mS1, func(e mEntry) (mEntry, bool) { return e, e.who != alice })
		}},
		{"carol is disabled", m.of(carol, func(e *mEntry) { e.disabled = true })},
		{"carol is enabled", m.of(carol, func(e *mEntry) { e.disabled = false })},
		// With her former entry there, she has two accounts, and the core
		// counts them as two people (docs/limitations.md).
		{"alice comes back with a new entry", func(w *mWorld) {
			if !slices.ContainsFunc([]byte(w.srv[mS1]), func(n byte) bool { return m.at(n).who == alice }) {
				m.put(mS1, alice, "alice", "61")(w)
			}
		}},
		{"somebody new gets the login of alice", m.put(mS1, newcomer, "alice", "99")},
		{"alice is made again", m.of(alice, func(e *mEntry) { e.id = "61" })},
		{"carol is made again", m.of(carol, func(e *mEntry) { e.id = "65" })},
		{"carol is made again as tmp", m.of(carol, func(e *mEntry) { e.id, e.login = "65", "tmp" })},
		{"carol is in B too", m.put(mS2, carol, "carol", "75")},
		{"somebody in B gets the identifier of alice", func(w *mWorld) {
			m.edit(w, mS2, func(e mEntry) (mEntry, bool) {
				if e.who == other {
					e.id = "11"
				}
				return e, true
			})
		}},
		{"mallory gets the identifier of carol", func(w *mWorld) {
			n := m.entry(mallory, "mallory", "15", false, false)
			if !strings.Contains(w.srv[mS1], string([]byte{n})) {
				w.srv[mS1] = sorted(append([]byte(w.srv[mS1]), n))
			}
		}},
		{"the identifiers are hidden", hide(true)},
		{"the identifiers are shown", hide(false)},
		{"the term passes", func(w *mWorld) { // 2FA of whom no copy has goes
			for i := range w.rec {
				key := identity.UUIDKey(mUUID(mIDs[i]))
				if !slices.ContainsFunc(w.copy[:], func(list string) bool { return m.holds(list, key) }) {
					w.rec[i].tfa = false
				}
			}
		}},
		{"the store is copied", func(w *mWorld) { st := w.mStore; w.saved = &st }},
		{"the store is restored", func(w *mWorld) {
			if w.saved != nil {
				w.mStore = *w.saved
			}
		}},
		{"the administrator decides", m.decide},
	}
}

// decide: the administrator is right about who it is. What passes to the same
// person is what nameWatch.pass writes.
func (m *model) decide(w *mWorld) {
	if w.waits == [9]uint16{} {
		return
	}
	w.book = w.book.Clone()
	for k := range w.waits {
		for q := range mIDs {
			if w.waits[k]&(1<<q) == 0 {
				continue
			}
			if mBorn[mIDs[k]] == mBorn[mIDs[q]] {
				w.rec[k].had = w.rec[k].had || w.rec[q].had
				w.rec[k].block = w.rec[k].block || w.rec[q].block
			}
			w.book.Decide(identity.UUIDKey(mUUID(mIDs[k])), identity.UUIDKey(mUUID(mIDs[q])))
		}
	}
	w.waits, w.unasked = [9]uint16{}, [9]uint16{}
	m.sum(&w.mStore)
}

// worlds are the first states: one copy of a directory, two copies of it, and
// an update from a version that let carol, made again, pass by the block.
func (m *model) worlds() []*mWorld {
	out := make([]*mWorld, 0, 3)
	for i, name := range []string{"one copy", "two copies", "an update"} {
		w := &mWorld{cfg: [4]int8{mS1, mS2, mNone, mNone}, trail: &mStep{name: name}}
		if i == 1 {
			w.cfg[mZ] = mS1
		}
		now := "15"
		if i == 2 {
			now = "65"
		}
		w.srv = [3]string{
			sorted([]byte{m.entry(alice, "alice", "11", false, false), m.entry(carol, "carol", now, false, false)}),
			string([]byte{m.entry(other, "alice", "22", false, false)}),
			sorted([]byte{m.entry(alice, "alice", "81", false, false), m.entry(carol, "carol", "85", false, false)}),
		}
		w.rec[slices.Index(mIDs, "11")] = mRecord{tfa: true, had: true}
		w.rec[slices.Index(mIDs, "15")] = mRecord{block: true}
		w.named[slices.Index(mIDs, "15")] = 1 << slices.Index(mLogins, "carol")
		m.start(w)
		out = append(out, w)
	}
	return out
}

// value names a state; the way to it is no part of it.
func (w *mWorld) value() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%q%v%v%q", w.srv, w.cfg, w.read, w.copy)
	stored := func(st *mStore) { fmt.Fprint(&b, st.rec, st.waits, st.unasked, st.named, st.bookSum) }
	stored(&w.mStore)
	if w.saved != nil {
		stored(w.saved)
	}
	return b.String()
}

// mFound is the first state that breaks a promise.
type mFound struct{ rule, text, trail string }

// explore looks at every state within depth steps, each of them once, and
// returns what it found first of every promise; stop ends it with the first
// one.
func (m *model) explore(depth int, stop bool) (states, edge int, found map[string]mFound) {
	found = map[string]mFound{}
	acts := m.actions()
	front := m.worlds()
	seen := map[string]bool{}
	for _, w := range front {
		seen[w.value()] = true
		if rule, text := m.broken(w); rule != "" {
			found[rule] = mFound{rule, text, w.trail.String()}
		}
	}
	type next struct {
		w          *mWorld
		value      string
		rule, text string
		forged     bool
	}
	for range depth {
		if stop && len(found) > 0 {
			break
		}
		parts := make([][]next, runtime.GOMAXPROCS(0))
		var mu sync.RWMutex
		var wg sync.WaitGroup
		for p := range parts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := p; i < len(front); i += len(parts) {
					for _, a := range acts {
						n := *front[i]
						a.do(&n)
						v := n.value()
						mu.RLock()
						known := seen[v]
						mu.RUnlock()
						if known {
							continue
						}
						mu.Lock()
						known = seen[v]
						seen[v] = true
						mu.Unlock()
						if known {
							continue
						}
						n.trail = &mStep{name: a.name, prev: front[i].trail}
						x := next{w: &n, value: v, forged: m.forged(&n)}
						if !x.forged {
							x.rule, x.text = m.broken(&n)
						}
						parts[p] = append(parts[p], x)
					}
				}
			}()
		}
		wg.Wait()
		front = front[:0:0]
		for _, part := range parts {
			for _, x := range part {
				front = append(front, x.w)
				if x.forged {
					edge++
				}
				if old, ok := found[x.rule]; x.rule != "" && (!ok || cmp.Compare(x.w.trail.String(), old.trail) < 0) {
					found[x.rule] = mFound{x.rule, x.text, x.w.trail.String()}
				}
			}
		}
	}
	return len(seen), edge, found
}

// TestModel_EverySequence is TESTING.md 685: no sequence of five changes breaks
// a promise.
func TestModel_EverySequence(t *testing.T) {
	t.Parallel()
	m := &model{mTable: newTable(), on: allRules}
	begin := time.Now()
	states, edge, found := m.explore(5, false)
	t.Logf("%d states, %d beyond the boundary of trust, %s", states, edge, time.Since(begin).Round(time.Millisecond))
	for _, f := range found {
		t.Errorf("%s: %s: %s", f.rule, f.trail, f.text)
	}
}

// TestModel_EveryRule: without any of the rules some sequence breaks a promise,
// so every rule is needed and the model sees it.
func TestModel_EveryRule(t *testing.T) {
	t.Parallel()
	for r := mRules(1); r < allRules && r != 0; r <<= 1 {
		m := &model{mTable: newTable(), on: allRules &^ r}
		begin := time.Now()
		states, _, found := m.explore(5, true)
		t.Logf("without %q: %d states, %s", mRuleNames[r], states, time.Since(begin).Round(time.Millisecond))
		for _, f := range found {
			t.Logf("  %s: %s: %s", f.rule, f.trail, f.text)
		}
		if len(found) == 0 {
			t.Errorf("without the rule %q nothing breaks", mRuleNames[r])
		}
	}
}
