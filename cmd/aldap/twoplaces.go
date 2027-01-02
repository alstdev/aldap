package main

// This file: one record key in two places (SPEC §50.2, rule 6): with people of
// two directories that have no server in common, or twice in one directory.
// Nobody can tell whose the records are, so none of these people signs in and
// none has records until the key stands in one place; a block holds for all of
// them, and an alert names the directories.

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
	"aldap/internal/events"
	"aldap/internal/vdir"
)

const (
	// sharedNames is how many accounts the log and the alert name at once.
	sharedNames = 20
	// metTerm is how long a person whom only an application without a copy
	// read from a directory counts as one of its people.
	metTerm = 24 * time.Hour
)

// sharedCopy is a copy of a directory.
type sharedCopy struct {
	profile, upstream string
	rep               *cache.Replica
}

// keyPlaces is what the running configuration says about the places of a key;
// it is replaced, never changed.
type keyPlaces struct {
	copies  []sharedCopy
	adminUp string // upstream of the selection of administrators
	// one are the pairs of upstreams that name a server in common: two
	// sections of one directory. several: there are two that do not.
	one     map[[2]string]bool
	several bool
	// where tells by upstream which directory it is: the name alone may pass
	// to another one.
	where map[string]string
}

// keyPlacesOf reads a configuration with its profiles. The people of
// server.mode = standalone are those of the own directory alone.
func keyPlacesOf(cfg *config.Config, profiles []*servedProfile) *keyPlaces {
	st := &keyPlaces{one: map[[2]string]bool{}, where: map[string]string{}}
	if cfg.Server.Mode == "standalone" {
		return st
	}
	names := sortedKeys(cfg.Upstreams)
	for _, a := range names {
		st.where[a] = strings.Join(append(slices.Clone(cfg.Upstreams[a].Servers), cfg.Upstreams[a].BaseDN), " ")
		for _, b := range names {
			same := a == b || cfg.Upstreams[a].SharesServer(cfg.Upstreams[b])
			st.one[[2]string{a, b}] = same
			st.several = st.several || !same
		}
	}
	for _, sp := range profiles {
		if sp.cache != nil && sp.cache.replica != nil {
			st.copies = append(st.copies, sharedCopy{profile: sp.name, upstream: sp.cfg.Upstream, rep: sp.cache.replica})
		}
	}
	if len(cfg.Web.Admin.Groups()) > 0 {
		st.adminUp = cfg.Web.Admin.UpstreamName(cfg)
	}
	return st
}

// keyHolder is a place where keys stand: a copy, the selection or the people
// met without a copy. get returns the account with the key, repeated says that
// the place itself has the key twice, and shared lists its marked accounts.
type keyHolder struct {
	upstream string
	get      func(key string) (dirstate.Account, bool)
	repeated func(key string) bool
	shared   func() []dirstate.Account
}

func copyHolder(up string, data any) keyHolder {
	return keyHolder{upstream: up,
		get:      func(key string) (dirstate.Account, bool) { return vdir.ReplicaHolder(data, key) },
		repeated: func(key string) bool { return vdir.ReplicaRepeated(data, key) },
		shared:   func() []dirstate.Account { return vdir.ReplicaShared(data) }}
}

func adminHolder(up string, admins []dirstate.Admin) keyHolder {
	byKey := make(map[string]*dirstate.Admin, len(admins))
	for i := range admins {
		if key := admins[i].Account.OwnKey(); key != "" && admins[i].Role != "" { // without a role it was not read
			byKey[key] = &admins[i]
		}
	}
	return keyHolder{upstream: up, get: func(key string) (dirstate.Account, bool) {
		if a := byKey[key]; a != nil {
			return a.Account, true
		}
		return dirstate.Account{}, false
	}, repeated: func(key string) bool {
		a := byKey[key]
		return a != nil && a.Repeated
	}, shared: func() []dirstate.Account {
		var out []dirstate.Account
		for i := range admins {
			if admins[i].Account.Shared && admins[i].Role != "" {
				out = append(out, admins[i].Account)
			}
		}
		return out
	}}
}

// other returns the directory of hs that has the key too, for an account of
// the directory up: another one, or up itself when its key stands there twice.
func (st *keyPlaces) other(up, key string, hs []keyHolder) (string, bool) {
	if key == "" {
		return "", false
	}
	for i := range hs {
		h := &hs[i]
		if st.one[[2]string{up, h.upstream}] {
			if h.repeated(key) {
				return h.upstream, true
			}
		} else if _, ok := h.get(key); ok {
			return h.upstream, true
		}
	}
	return "", false
}

// metAccount is a person whom an application without a copy read from a
// directory.
type metAccount struct {
	acct dirstate.Account
	at   time.Time
}

// sharedKey is a key that stands in two places.
type sharedKey struct {
	upstreams [2]string
	since     time.Time
	name      string // the account of one of the two
}

// keyWatch marks the accounts whose record key stands in two places. A nil
// one (no store) marks nobody.
type keyWatch struct {
	v     *vaultState
	state atomic.Pointer[keyPlaces]
	// mu holds one change of a copy or of the selection at a time: no two of
	// them are served that both give one key to a person. formerAdmins: the
	// selection was read from the directory that had the name before.
	mu           sync.Mutex
	formerAdmins atomic.Bool

	metMu sync.Mutex
	met   map[string]map[string]metAccount // upstream → record key
	swept time.Time                        // when met was last rid of old ones

	foundMu sync.Mutex
	found   map[string]sharedKey // by record key
	// keyless is since when a directory has accounts without an identifier.
	keyless map[string]time.Time
}

// configure takes the directories of a started configuration.
func (s *keyWatch) configure(st *keyPlaces) {
	if s == nil {
		return
	}
	if old := s.state.Load(); old != nil {
		s.metMu.Lock()
		maps.DeleteFunc(s.met, func(up string, _ map[string]metAccount) bool { return st.where[up] != old.where[up] })
		s.metMu.Unlock()
		if st.where[st.adminUp] != old.where[old.adminUp] {
			s.formerAdmins.Store(true)
		}
	}
	s.state.Store(st)
	s.check()
}

// check marks the accounts by what the copies and the selection say now.
func (s *keyWatch) check() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.state.Load(); st != nil {
		s.mark(st)
	}
}

// holders are the places as they are now; a copy or a selection that is not
// read yet has nobody.
func (s *keyWatch) holders(st *keyPlaces) []keyHolder {
	var hs []keyHolder
	for _, c := range st.copies {
		if data, _, ok := c.rep.Current(); ok {
			hs = append(hs, copyHolder(c.upstream, data))
		}
	}
	if st.adminUp != "" && !s.formerAdmins.Load() {
		if admins, err := s.v.fullSelection(); err == nil {
			hs = append(hs, adminHolder(st.adminUp, admins))
		}
	}
	if !st.several {
		return hs
	}
	s.metMu.Lock()
	defer s.metMu.Unlock()
	for up := range s.met {
		hs = append(hs, keyHolder{upstream: up, get: func(key string) (dirstate.Account, bool) { return s.metNow(up, key) },
			repeated: func(string) bool { return false }, shared: func() []dirstate.Account { return nil }})
	}
	return hs
}

// metNow returns the person of the directory up with the key who was met
// without a copy of late.
func (s *keyWatch) metNow(up, key string) (dirstate.Account, bool) {
	s.metMu.Lock()
	defer s.metMu.Unlock()
	m, ok := s.met[up][key]
	return m.acct, ok && s.v.now().Sub(m.at) < metTerm
}

// publisher is cache.ReplicaOptions.Publish of a copy of the directory up:
// before the copy is served, the others give up the keys they have in common
// with it.
func (s *keyWatch) publisher(up string) func(data any, set func(data any)) {
	if s == nil {
		return nil
	}
	return func(data any, set func(data any)) {
		s.v.names.sweep(up, vdir.ReplicaAccounts(data))
		s.mu.Lock()
		defer s.mu.Unlock()
		st := s.state.Load()
		if st == nil { // before the first configuration runs
			set(data)
			return
		}
		hs := s.holders(st)
		data, _ = vdir.ShareKeys(data, st.in(up, hs))
		s.revise(st, append(hs, copyHolder(up, data)))
		set(data)
		s.mark(st)
	}
}

// checkNames looks at the people of the copies and of the selection that were
// read while the store was locked.
func (s *keyWatch) checkNames() {
	if s == nil {
		return
	}
	st := s.state.Load()
	if st == nil {
		return
	}
	for _, c := range st.copies {
		if data, _, ok := c.rep.Current(); ok {
			s.v.names.sweep(c.upstream, vdir.ReplicaAccounts(data))
		}
	}
	if admins, err := s.v.fullSelection(); err == nil && st.adminUp != "" && !s.formerAdmins.Load() {
		s.v.names.sweep(st.adminUp, adminAccounts(admins))
	}
}

// adminAccounts are the accounts of a selection that were read from the
// directory: an account whose role waits for a confirmation was not.
func adminAccounts(admins []dirstate.Admin) []dirstate.Account {
	out := make([]dirstate.Account, 0, len(admins))
	for i := range admins {
		if admins[i].Role != "" {
			out = append(out, admins[i].Account)
		}
	}
	return out
}

// publishAdmins gives set the selection to serve, with the accounts marked
// that share their keys, and returns it.
func (s *keyWatch) publishAdmins(admins []dirstate.Admin, set func([]dirstate.Admin) error) ([]dirstate.Admin, error) {
	if s == nil {
		return admins, set(admins)
	}
	if st := s.state.Load(); st != nil && st.adminUp != "" {
		s.v.names.sweep(st.adminUp, adminAccounts(admins))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state.Load()
	if st == nil || st.adminUp == "" {
		return admins, set(admins)
	}
	hs := s.holders(st)
	admins = shareAdmins(admins, st.in(st.adminUp, hs))
	s.revise(st, append(hs, adminHolder(st.adminUp, admins)))
	err := set(admins)
	if err == nil {
		s.formerAdmins.Store(false)
	}
	s.mark(st)
	return admins, err
}

// in is other as the test of a key of the directory up.
func (st *keyPlaces) in(up string, hs []keyHolder) func(key string) bool {
	return func(key string) bool {
		_, ok := st.other(up, key, hs)
		return ok
	}
}

// shareAdmins is vdir.ShareKeys of the selection.
func shareAdmins(admins []dirstate.Admin, shared func(key string) bool) []dirstate.Admin {
	out := admins
	for i := range admins {
		a := &admins[i]
		if key := a.Account.OwnKey(); key != "" && a.Account.Shared != (a.Repeated || shared(key)) {
			if &out[0] == &admins[0] {
				out = slices.Clone(admins)
			}
			out[i].Account.Share(!a.Account.Shared)
		}
	}
	return out
}

// revise marks the copies and the selection in use by hs; the caller holds mu.
func (s *keyWatch) revise(st *keyPlaces, hs []keyHolder) {
	for _, c := range st.copies {
		c.rep.Revise(func(data any) (any, bool) { return vdir.ShareKeys(data, st.in(c.upstream, hs)) })
	}
	if st.adminUp == "" {
		return
	}
	if admins, err := s.v.fullSelection(); err == nil && len(admins) > 0 {
		s.v.setSelection(shareAdmins(admins, st.in(st.adminUp, hs)))
	}
}

// mark marks every place by the others and notes the common keys; the caller
// holds mu.
func (s *keyWatch) mark(st *keyPlaces) {
	s.revise(st, s.holders(st))
	s.note(st)
}

// repeated is vdir.Options.Repeated of an application of the directory up: an
// account that was read from the directory, not from a copy, stands in another
// place too. Of an application without a copy the account is remembered, so
// another directory with the same key is told from now on.
func (s *keyWatch) repeated(up string, a *dirstate.Account) bool {
	if s == nil {
		return false
	}
	st, key := s.state.Load(), a.OwnKey()
	if st == nil || key == "" {
		return false
	}
	_, ok := st.other(up, key, s.holders(st))
	if st.several && s.meet(up, key, a) && ok {
		s.check() // the people of the copies with this key are closed too
	}
	return ok
}

// meet remembers the account; it reports whether it is new.
func (s *keyWatch) meet(up, key string, a *dirstate.Account) bool {
	s.metMu.Lock()
	defer s.metMu.Unlock()
	now := s.v.now()
	if s.met == nil {
		s.met = map[string]map[string]metAccount{}
	}
	if now.Sub(s.swept) >= metTerm {
		s.swept = now
		for _, people := range s.met {
			maps.DeleteFunc(people, func(_ string, m metAccount) bool { return now.Sub(m.at) >= metTerm })
		}
	}
	if s.met[up] == nil {
		s.met[up] = map[string]metAccount{}
	}
	old, ok := s.met[up][key]
	s.met[up][key] = metAccount{acct: *a, at: now}
	return !ok || now.Sub(old.at) >= metTerm
}

// elsewhere is vdir.Options.Elsewhere of an application of the directory up:
// the DNs under which the copies of the other applications of the same
// directory have a key.
func (s *keyWatch) elsewhere(profile, up, key string) []string {
	if s == nil {
		return nil
	}
	st := s.state.Load()
	if st == nil {
		return nil
	}
	var out []string
	for _, c := range st.copies {
		if c.profile == profile || !st.one[[2]string{up, c.upstream}] {
			continue
		}
		if data, _, ok := c.rep.Current(); ok {
			if a, ok := vdir.ReplicaHolder(data, key); ok {
				out = append(out, a.DN)
			}
		}
	}
	return out
}

func pairOf(a, b string) [2]string { return [2]string{min(a, b), max(a, b)} }

// note keeps the common keys for the alert and tells the log the new ones,
// without the names of people (SPEC §47.6).
func (s *keyWatch) note(st *keyPlaces) {
	now := s.v.now().UTC()
	hs := s.holders(st)
	type held struct {
		up   string
		acct dirstate.Account
	}
	var people []held
	for i := range hs {
		for _, a := range hs[i].shared() {
			people = append(people, held{hs[i].upstream, a})
		}
	}
	s.metMu.Lock()
	for up, met := range s.met {
		for _, m := range met {
			if now.Sub(m.at) < metTerm {
				people = append(people, held{up, m.acct})
			}
		}
	}
	s.metMu.Unlock()
	next, fresh := map[string]sharedKey{}, map[[2]string]int{}
	s.foundMu.Lock()
	for i := range people {
		p := &people[i]
		key := p.acct.OwnKey()
		if _, ok := next[key]; ok {
			continue
		}
		other, ok := st.other(p.up, key, hs)
		if !ok {
			continue
		}
		sk := sharedKey{upstreams: pairOf(p.up, other), since: now, name: p.acct.Name()}
		if old, known := s.found[key]; known && old.upstreams == sk.upstreams {
			sk.since = old.since
		} else {
			fresh[sk.upstreams]++
		}
		next[key] = sk
	}
	s.found = next
	s.foundMu.Unlock()
	for pair, n := range fresh {
		s.v.ev.Emit(events.Event{Event: events.AccountHeld, Level: events.LevelMedium,
			Data: map[string]any{"upstream": placesText(pair), "reason": events.HeldKey, "accounts": n}})
		s.v.logger().Warn("the same record key stands in two places: these people have no access until it stands in one", "upstreams", placesText(pair), "keys", n)
	}
}

// placesText names the places of a key: two directories, or one of them that
// has the key twice.
func placesText(pair [2]string) string {
	if pair[0] == pair[1] {
		return pair[0]
	}
	return strings.Join(pair[:], ", ")
}

// holds reports whether a record key is known to stand in two places.
func (s *keyWatch) holds(key string) bool {
	if s == nil {
		return false
	}
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	_, ok := s.found[key]
	return ok
}

// alerts names the directories with keys in common, and accounts of theirs.
func (s *keyWatch) alerts() []api.Alert {
	if s == nil {
		return nil
	}
	if st := s.state.Load(); st != nil {
		s.note(st) // what was met without a copy ends by its term
	}
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	pairs := map[[2]string]*api.Alert{}
	for _, sk := range s.found {
		a := pairs[sk.upstreams]
		if a == nil {
			a = &api.Alert{Reason: api.RecordsTwoDirectories, Object: placesText(sk.upstreams), Since: sk.since}
			pairs[sk.upstreams] = a
		}
		a.Accounts++
		a.Names = append(a.Names, sk.name)
		if sk.since.Before(a.Since) {
			a.Since = sk.since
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

// recordAlerts are the alerts about what tells people apart: the names and the
// identifiers of others, the accounts without one, the groups of the
// administrators not read in full, and the copies that lack many accounts
// (SPEC §50.2, §50.3, §17.3).
func (d *daemon) recordAlerts() []api.Alert {
	v := d.state.vault
	if v == nil {
		return nil
	}
	return slices.Concat(v.names.alerts(), v.places.alerts(), d.noKeyAlerts(), v.selectionAlerts(), v.lossAlerts())
}

// noKeyAlerts count the accounts of the copies of every directory without an
// identifier.
func (d *daemon) noKeyAlerts() []api.Alert {
	noKey := map[string]map[string]bool{}
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		for _, a := range vdir.ReplicaAccounts(data) {
			if a.NoID && !a.Shared {
				if noKey[sp.cfg.Upstream] == nil {
					noKey[sp.cfg.Upstream] = map[string]bool{}
				}
				noKey[sp.cfg.Upstream][canonDN(a.DN)] = true
			}
		}
	}
	since := d.state.vault.places.keylessSince(sortedKeys(noKey))
	out := make([]api.Alert, 0, len(noKey))
	for _, up := range sortedKeys(noKey) {
		out = append(out, api.Alert{Reason: api.RecordsNoKey, Object: up, Accounts: len(noKey[up]), Since: since[up]})
	}
	return out
}

// keylessSince says since when each of the directories has accounts without
// an identifier, and forgets the other ones.
func (s *keyWatch) keylessSince(ups []string) map[string]time.Time {
	s.foundMu.Lock()
	defer s.foundMu.Unlock()
	now := make(map[string]time.Time, len(ups))
	for _, up := range ups {
		if now[up] = s.keyless[up]; now[up].IsZero() {
			now[up] = s.v.now()
		}
	}
	s.keyless = now
	return now
}
