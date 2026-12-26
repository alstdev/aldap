package main

// This file: record keys that people of two directories have in common
// (SPEC §16.1). The key of an account of a kind = "generic" directory is a
// value of its entry or its DN, and another directory may have a person with
// the same one. Records under such a key would be of both, so neither has a
// key: the copies of the directories and the selection of administrators
// mark these accounts (dirstate.Account.Shared), and an alert names the
// directories.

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
	// sharedNames is how many accounts the log names at once.
	sharedNames = 20
	// sharedSeen is how long the alert tells a common key that only a
	// request of an application without a copy showed.
	sharedSeen = 24 * time.Hour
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
	// several: there is more than one generic directory. Nothing can be in
	// common otherwise.
	several bool
	// same are the pairs of upstreams that name a server in common.
	same map[[2]string]bool
}

// sharedKey is a key people of two directories have in common.
type sharedKey struct {
	upstreams [2]string
	since     time.Time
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
	// view is what holders told last, for the accounts read outside a copy.
	view atomic.Pointer[[]keyHolder]
	// mu holds one change of a copy or of the selection at a time: no two
	// of them are served that both give one key to a person.
	mu sync.Mutex

	// found are the common keys of the copies and of the selection, live
	// those of the accounts read outside a copy.
	foundMu     sync.Mutex
	found, live map[string]sharedKey
}

// sharedStateOf reads a configuration with its profiles.
func sharedStateOf(cfg *config.Config, profiles []*servedProfile) *sharedState {
	st := &sharedState{same: map[[2]string]bool{}}
	var names []string
	for _, name := range sortedKeys(cfg.Upstreams) {
		if u := cfg.Upstreams[name]; u != nil && u.Kind == "generic" && cfg.Server.Mode != "standalone" {
			names = append(names, name)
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
		}
	}
	if len(cfg.Web.Admin.Groups()) > 0 {
		if up := cfg.Web.Admin.UpstreamName(cfg); slices.Contains(names, up) {
			st.adminUp = up
		}
	}
	return st
}

// configure takes the directories of a started configuration.
func (s *sharedKeys) configure(st *sharedState) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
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

// marks tells whether an account of up shares its key. While something is
// not read yet (complete is false) a mark made before stays: the other
// person may be there.
func (st *sharedState) marks(up string, hs []keyHolder, complete bool) func(key string, a *dirstate.Account) bool {
	return func(key string, a *dirstate.Account) bool {
		_, ok := st.other(up, key, a, hs)
		return ok || st.several && !complete && a.Shared
	}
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
		hs, complete := s.holders(st)
		data, _ = vdir.ShareKeys(data, st.marks(up, hs, complete))
		s.revise(st, append(hs, copyHolder(up, data)), false)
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
		hs, complete := s.holders(st)
		admins = shareAdmins(admins, st.marks(st.adminUp, hs, complete))
		s.revise(st, append(hs, adminHolder(st.adminUp, admins)), false)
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
// and notes the common keys for the alert; the caller holds mu.
func (s *sharedKeys) review() {
	st := s.state.Load()
	if st == nil {
		return
	}
	hs, complete := s.holders(st)
	s.revise(st, hs, complete)
	hs, _ = s.holders(st)
	s.view.Store(&hs)
	s.note(st, hs)
}

// revise marks the copies and the selection in use; the caller holds mu.
func (s *sharedKeys) revise(st *sharedState, hs []keyHolder, complete bool) {
	for _, c := range st.copies {
		c.rep.Revise(func(data any) (any, bool) { return vdir.ShareKeys(data, st.marks(c.upstream, hs, complete)) })
	}
	if st.adminUp == "" {
		return
	}
	if admins, err := s.v.fullSelection(); err == nil && len(admins) > 0 {
		s.v.setSelection(shareAdmins(admins, st.marks(st.adminUp, hs, complete)))
	}
}

// mark marks an account an application without a copy asks about.
func (s *sharedKeys) mark(up string, a *dirstate.Account) {
	if s == nil {
		return
	}
	st, hs := s.state.Load(), s.view.Load()
	if st == nil || hs == nil {
		return
	}
	key := a.OwnKey()
	other, ok := st.other(up, key, a, *hs)
	if !ok {
		return
	}
	a.Share(true)
	if slices.ContainsFunc(st.copies, func(c sharedCopy) bool { return c.upstream == up }) {
		return // the copy tells it
	}
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	now := s.v.now().UTC()
	sk, known := s.live[key]
	if !known || now.Sub(sk.at) >= sharedSeen {
		sk = sharedKey{upstreams: pairOf(up, other), since: now, up: up}
	}
	if s.live == nil {
		s.live = map[string]sharedKey{}
	}
	sk.acct, sk.at = *a, now
	s.live[key] = sk
}

func pairOf(a, b string) [2]string { return [2]string{min(a, b), max(a, b)} }

// note keeps the common keys for the alert and tells the log the new ones.
func (s *sharedKeys) note(st *sharedState, hs []keyHolder) {
	now := s.v.now().UTC()
	s.foundMu.Lock()
	next := map[string]sharedKey{}
	fresh := map[[2]string][]string{}
	add := func(up string, a *dirstate.Account) {
		key := a.OwnKey()
		if _, ok := next[key]; ok {
			return
		}
		old, known := s.found[key]
		other, ok := st.other(up, key, a, hs)
		switch pair := pairOf(up, other); {
		case ok && (!known || old.upstreams != pair):
			next[key] = sharedKey{upstreams: pair, since: now}
			fresh[pair] = append(fresh[pair], a.Name())
		case known:
			next[key] = old
		}
	}
	for _, c := range st.copies {
		if data, _, ok := c.rep.Current(); ok {
			accts := vdir.ReplicaShared(data)
			for i := range accts {
				add(c.upstream, &accts[i])
			}
		}
	}
	if st.adminUp != "" {
		if admins, err := s.v.fullSelection(); err == nil {
			for i := range admins {
				if admins[i].Account.Shared {
					add(st.adminUp, &admins[i].Account)
				}
			}
		}
	}
	s.found = next
	maps.DeleteFunc(s.live, func(key string, sk sharedKey) bool {
		_, ok := st.other(sk.up, key, &sk.acct, hs)
		return !ok
	})
	s.foundMu.Unlock()
	for pair, names := range fresh {
		slices.Sort(names)
		s.v.logger().Warn("people of two directories have the same record key: they have no Insigno password, 2FA or console until the keys differ",
			"upstreams", strings.Join(pair[:], ", "), "keys", len(names), "accounts", strings.Join(names[:min(len(names), sharedNames)], ", "))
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

// alerts names the pairs of directories with keys in common.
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
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b api.Alert) int { return strings.Compare(a.Object, b.Object) })
	return out
}
