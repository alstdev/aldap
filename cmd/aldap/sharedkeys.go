package main

// This file: record keys that people of two directories have in common
// (SPEC §16.1). The key of an account of a kind = "generic" directory is a
// value of its entry or its DN, and another directory may have a person with
// the same one. Records under such a key would be of both, so neither has a
// key: the copies of the directories and the selection of administrators
// mark these accounts (dirstate.Account.Shared), and an alert names the
// directories. Whose the records are when the keys differ again tells
// keyowners.go.

import (
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/cache"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/vdir"
)

const (
	// sharedNames is how many accounts the log and the alert name at once.
	sharedNames = 20
	// sharedSeen is how long the alert tells a common key that only a
	// request of an application without a copy showed.
	sharedSeen = 24 * time.Hour
	// sharedAgain is how soon the people of directories without a copy are
	// looked at again while one of them is refused for a common key.
	sharedAgain = time.Minute
)

// keyHolder tells which account of a directory has a record key.
type keyHolder struct {
	upstream string
	get      func(key string) (dirstate.Account, bool)
}

// sharedCopy is a copy of a generic directory.
type sharedCopy struct {
	upstream string
	rep      *cache.Replica
}

// sharedState is what the running configuration says; it is replaced, never
// changed.
type sharedState struct {
	copies  []sharedCopy
	adminUp string // upstream of the selection when it is a generic one
	generic map[string]bool
	// several: there is more than one generic directory. Nothing can be in
	// common otherwise.
	several bool
	// same are the pairs of upstreams that name a server in common.
	same map[[2]string]bool
	// places are where the generic directories are, dirs what a look found
	// them to be (keydirs.go).
	places map[string]dirPlace
	dirs   []keyDir
	// upstreams are the sections of the generic directories, sections those
	// of the applications with a copy.
	upstreams map[string]*config.Upstream
	sections  []copySection
}

// sharedKey is a key people of two directories have in common.
type sharedKey struct {
	upstreams [2]string
	since     time.Time
	// name is the account of one of the two.
	name string
	// Of an account read outside a copy: its directory, the account and when
	// it was seen last.
	up   string
	acct dirstate.Account
	at   time.Time
}

// sharedKeys marks the accounts whose record key a person of another
// directory has too. A nil sharedKeys (no store) marks nobody.
type sharedKeys struct {
	v     *vaultState
	state atomic.Pointer[sharedState]
	// view is the last look, for the accounts read outside a copy.
	view atomic.Pointer[keyView]
	// mu holds one change of a copy or of the selection at a time: no two
	// of them are served that both give one key to a person.
	mu sync.Mutex
	// owners are the notes of keyowners.go by record key; the map is
	// replaced, never changed. read says that they were read from the store.
	owners map[string]keyOwner
	read   bool
	// dirs is the list of keydirs.go as it was read or written; nil when
	// there is none yet. ran are the marks of dirsMark in the store, and
	// marked is the configuration marked last.
	dirs   []keyDir
	ran    []string
	marked *sharedState
	// history are the keys the sign-in history had at historyAt.
	history   map[string]bool
	historyAt time.Time

	// found are the common keys of the copies and of the selection, live
	// those of the accounts read outside a copy, outside these accounts by
	// their entry, outsideBy their entries by the key.
	foundMu     sync.Mutex
	found, live map[string]sharedKey
	outside     map[string]outsider
	outsideBy   map[string][]string
	unsure      int          // accounts told last that wait for a copy
	waiting     atomic.Bool  // soon has a look to come
	looked      atomic.Int64 // time of the last look, Unix seconds
}

// sharedStateOf reads a configuration with its profiles.
func sharedStateOf(cfg *config.Config, profiles []*servedProfile) *sharedState {
	st := &sharedState{same: map[[2]string]bool{}, generic: map[string]bool{}, places: map[string]dirPlace{}, upstreams: map[string]*config.Upstream{}}
	var names []string
	for _, name := range sortedKeys(cfg.Upstreams) {
		if u := cfg.Upstreams[name]; u != nil && u.Kind == "generic" && cfg.Server.Mode != "standalone" {
			names = append(names, name)
			st.generic[name], st.places[name], st.upstreams[name] = true, placeOf(u), u
		}
	}
	st.several = len(names) > 1
	for _, a := range names {
		for _, b := range names {
			st.same[[2]string{a, b}] = cfg.Upstreams[a].SharesServer(cfg.Upstreams[b])
		}
	}
	for _, sp := range profiles {
		if sp.cache != nil && sp.cache.replica != nil && slices.Contains(names, sp.cfg.Upstream) {
			st.copies = append(st.copies, sharedCopy{upstream: sp.cfg.Upstream, rep: sp.cache.replica})
			st.sections = append(st.sections, copySection{name: sp.name, p: sp.cfg})
		}
	}
	if len(cfg.Web.Admin.Groups()) > 0 {
		if up := cfg.Web.Admin.UpstreamName(cfg); slices.Contains(names, up) {
			st.adminUp = up
		}
	}
	return st
}

// configure takes the directories of a started configuration. Whose the
// records are is noted before a directory leaves it.
func (s *sharedKeys) configure(st *sharedState) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.state.Load(); old != nil {
		s.look(old)
	}
	s.state.Store(st)
	s.review()
}

// stranger reports whether b of the directory ub is somebody else than a of
// ua, not the same entry of one directory.
func (st *sharedState) stranger(ua string, a *dirstate.Account, ub string, b *dirstate.Account) bool {
	switch {
	case ua == ub:
		return false
	case a.Entry != "" && a.Entry == b.Entry:
		return false
	}
	return !st.same[[2]string{ua, ub}] || a.EntryKey() != b.EntryKey()
}

// other returns a directory of hs other than up with a person who has the
// key and is not a.
func (st *sharedState) other(up, key string, a *dirstate.Account, hs []keyHolder) (string, bool) {
	if !st.several || a.GUID != "" || key == "" {
		return "", false
	}
	for i := range hs {
		if hs[i].upstream == up {
			continue
		}
		if b, ok := hs[i].get(key); ok && st.stranger(up, a, hs[i].upstream, &b) {
			return hs[i].upstream, true
		}
	}
	return "", false
}

func copyHolder(up string, data any) keyHolder {
	return keyHolder{upstream: up, get: func(key string) (dirstate.Account, bool) { return vdir.ReplicaHolder(data, key) }}
}

func adminHolder(up string, admins []dirstate.Admin) keyHolder {
	byKey := make(map[string]int, len(admins))
	for i := range admins {
		if key := admins[i].Account.OwnKey(); key != "" {
			byKey[key] = i
		}
	}
	return keyHolder{upstream: up, get: func(key string) (dirstate.Account, bool) {
		i, ok := byKey[key]
		if !ok {
			return dirstate.Account{}, false
		}
		return admins[i].Account, true
	}}
}

// holders are the copies and the selection as they are now; complete is
// false while one of them is not read.
func (s *sharedKeys) holders(st *sharedState) (hs []keyHolder, complete bool) {
	complete = true
	for _, c := range st.copies {
		data, _, ok := c.rep.Current()
		if !ok {
			complete = false
			continue
		}
		hs = append(hs, copyHolder(c.upstream, data))
	}
	if st.adminUp != "" {
		admins, err := s.v.fullSelection()
		if err != nil {
			return hs, false
		}
		hs = append(hs, adminHolder(st.adminUp, admins))
	}
	return hs, complete
}

// publisher is cache.ReplicaOptions.Publish of a copy of the directory up:
// before the copy is served, the others give up the keys they have in common
// with it.
func (s *sharedKeys) publisher(up string) func(data any, set func(data any)) {
	if s == nil {
		return nil
	}
	return func(data any, set func(data any)) {
		s.mu.Lock()
		defer s.mu.Unlock()
		st := s.state.Load()
		if st == nil { // before the first configuration runs
			set(data)
			return
		}
		w, _ := s.look(st)
		data, _ = vdir.ShareKeys(data, w.marks(up))
		s.revise(w.with(copyHolder(up, data)))
		set(data)
		s.review()
	}
}

// publishAdmins gives set the selection to serve, with the accounts marked
// that share their keys, and returns it.
func (s *sharedKeys) publishAdmins(admins []dirstate.Admin, set func([]dirstate.Admin) error) ([]dirstate.Admin, error) {
	if s == nil {
		return admins, set(admins)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.state.Load(); st != nil && st.adminUp != "" {
		w, _ := s.look(st)
		admins = shareAdmins(admins, w.marks(st.adminUp))
		s.revise(w.with(adminHolder(st.adminUp, admins)))
	}
	err := set(admins)
	s.review()
	return admins, err
}

// shareAdmins is vdir.ShareKeys of the selection.
func shareAdmins(admins []dirstate.Admin, shared func(key string, a *dirstate.Account) bool) []dirstate.Admin {
	out := admins
	for i := range admins {
		a := &admins[i].Account
		if key := a.OwnKey(); a.GUID == "" && key != "" {
			if on := shared(key, a); on != a.Shared {
				if &out[0] == &admins[0] {
					out = slices.Clone(admins)
				}
				out[i].Account.Share(on)
			}
		}
	}
	return out
}

// review marks the accounts by what the copies and the selection say now
// and notes the common keys for the alert; the caller holds mu. Records that
// have to leave their key do it in the background.
func (s *sharedKeys) review() {
	st := s.state.Load()
	if st == nil {
		return
	}
	w, due := s.look(st)
	s.show(w)
	if len(due) > 0 {
		s.v.keys.kick()
	}
}

// show puts a look in use: the accounts are marked by it, those an
// application without a copy asks about too, and the alert tells the common
// keys; the caller holds mu.
func (s *sharedKeys) show(w *keyView) {
	s.revise(w)
	marked := *w
	marked.hs, _ = s.holders(w.st)
	s.view.Store(&marked)
	s.note(&marked)
}

// revise marks the copies and the selection in use; the caller holds mu.
func (s *sharedKeys) revise(w *keyView) {
	for _, c := range w.st.copies {
		c.rep.Revise(func(data any) (any, bool) { return vdir.ShareKeys(data, w.marks(c.upstream)) })
	}
	if w.st.adminUp == "" {
		return
	}
	if admins, err := s.v.fullSelection(); err == nil && len(admins) > 0 {
		s.v.setSelection(shareAdmins(admins, w.marks(w.st.adminUp)))
	}
}

// mark marks an account an application without a copy asks about.
func (s *sharedKeys) mark(up string, a *dirstate.Account) {
	if s == nil {
		return
	}
	w := s.view.Load()
	key := a.OwnKey()
	if w == nil || a.GUID != "" || key == "" {
		return
	}
	copied := slices.ContainsFunc(w.st.copies, func(c sharedCopy) bool { return c.upstream == up })
	other, ok := w.other(up, key, a)
	if !copied && w.st.generic[up] {
		if met := s.noteOutside(w.st, up, key, a); met != "" && !ok {
			other, ok = met, true
		}
	}
	if ok || w.unsure(key, a) {
		a.Share(true)
	}
	if !ok || copied { // the copy tells it
		return
	}
	now := s.v.now().UTC()
	if at := time.Unix(s.looked.Load(), 0); w.st.generic[up] && (now.Before(at) || now.Sub(at) >= sharedAgain) {
		s.soon() // the other one may have another key since then
	}
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	sk, known := s.live[key]
	if !known || now.Sub(sk.at) >= sharedSeen {
		sk = sharedKey{upstreams: pairOf(up, other), since: now, up: up}
	}
	if s.live == nil {
		s.live = map[string]sharedKey{}
	}
	sk.acct, sk.at, sk.name = *a, now, a.Name()
	s.live[key] = sk
}

func pairOf(a, b string) [2]string { return [2]string{min(a, b), max(a, b)} }

// note keeps the common keys for the alert and tells the log the new ones.
func (s *sharedKeys) note(w *keyView) {
	now := s.v.now().UTC()
	next := map[string]sharedKey{}
	fresh := map[[2]string][]string{}
	unsure := 0
	s.foundMu.Lock()
	s.eachHeld(w.st, func(up string, a *dirstate.Account) {
		key := a.OwnKey()
		if _, ok := next[key]; ok || !a.Shared {
			return
		}
		old, known := s.found[key]
		other, ok := w.other(up, key, a)
		switch pair := pairOf(up, other); {
		case ok && (!known || old.upstreams != pair):
			sk := sharedKey{upstreams: pair, since: now, name: a.Name()}
			if o, noted := w.owners[key]; noted && o.Shared != nil {
				sk.since = o.Shared.Since
			}
			next[key] = sk
			fresh[pair] = append(fresh[pair], a.Name())
		case known:
			next[key] = old
		default:
			unsure++
		}
	})
	s.found = next
	maps.DeleteFunc(s.live, func(key string, sk sharedKey) bool {
		_, ok := w.other(sk.up, key, &sk.acct)
		return !ok
	})
	wait := unsure > 0 && s.unsure == 0
	s.unsure = unsure
	s.foundMu.Unlock()
	if wait {
		s.v.logger().Warn("accounts wait for the copies of all generic directories: another one may have the person whose their records are", "accounts", unsure)
	}
	for pair, names := range fresh {
		slices.Sort(names)
		s.v.logger().Warn("people of two directories have the same record key: they have no Insigno password, 2FA or admin panel until the keys differ",
			"upstreams", strings.Join(pair[:], ", "), "keys", len(names), "names", strings.Join(names[:min(len(names), sharedNames)], ", "))
	}
}

// holds reports whether a record key is known to be of people of two
// directories.
func (s *sharedKeys) holds(key string) bool {
	if s == nil {
		return false
	}
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	_, copied := s.found[key]
	_, live := s.live[key]
	return copied || live
}

// alerts names the pairs of directories with keys in common, and accounts of
// theirs: the log of the server has no names of people (SPEC §47.6).
func (s *sharedKeys) alerts() []api.Alert {
	if s == nil {
		return nil
	}
	now := s.v.now()
	pairs := map[[2]string]*api.Alert{}
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	add := func(sk sharedKey) {
		a := pairs[sk.upstreams]
		if a == nil {
			a = &api.Alert{Reason: api.RecordsTwoDirectories, Object: strings.Join(sk.upstreams[:], ", "), Since: sk.since}
			pairs[sk.upstreams] = a
		}
		a.Accounts++
		a.Names = append(a.Names, sk.name)
		if sk.since.Before(a.Since) {
			a.Since = sk.since
		}
	}
	for _, sk := range s.found {
		add(sk)
	}
	for key, sk := range s.live {
		if _, ok := s.found[key]; now.Sub(sk.at) >= sharedSeen {
			delete(s.live, key)
		} else if !ok {
			add(sk)
		}
	}
	out := make([]api.Alert, 0, len(pairs))
	for _, a := range pairs {
		slices.Sort(a.Names)
		a.Names = slices.Compact(a.Names)
		a.Names = a.Names[:min(len(a.Names), sharedNames)]
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b api.Alert) int { return strings.Compare(a.Object, b.Object) })
	return out
}
