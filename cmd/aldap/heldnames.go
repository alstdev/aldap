package main

// This file: an account with a name that belonged to another entry of the
// directory (SPEC §50.3). An entry deleted and created again has a new key, so
// the block, 2FA and password of Insigno under the former one are not its own:
// it waits until an administrator says whether it is the same person. The
// accounts of a copy are looked at before the copy is served, those of an
// application without a copy before their password goes to the directory. The
// people of server.mode = standalone are entries of the own directory, whose
// keys do not change with a name: nobody waits there.

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/store"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
)

// formersTimeout bounds the questions about the former holders of the names of
// one copy; whoever the directory did not answer about is asked about again
// with the next one.
const formersTimeout = 30 * time.Second

// namesMark is the mark of a store that knows the people of the copies a
// former version left: they were here before the rule.
const namesMark = "names/known"

// errNoIdentifier: nothing says what to ask the directory by.
var errNoIdentifier = errors.New("the identifier of the former entry is not known")

// askFunc asks the directory of an account of it whether it has the entry with
// another identifier too (Upstream.Has).
type askFunc func(ctx context.Context, upstream string, a *dirstate.Account, id string) (bool, error)

// nameWatch stops the accounts with a name that belonged to another entry.
type nameWatch struct {
	v     *vaultState
	holds *dirstate.Holds
	// links are the accounts that start with a link alone.
	links *dirstate.LinkOnly
	// ask is the question of the running generation, nil before the first.
	ask atomic.Pointer[askFunc]
	// cfg is the configuration in force: it names the directories of the kept
	// copies.
	cfg atomic.Pointer[config.Config]
	// ready: start went through the people of former copies.
	ready atomic.Bool
	// mu lets one change of holds, with the names that go with it, go at a
	// time: a decision is not undone by a sign-in that began before it.
	mu sync.Mutex
}

func newNameWatch(v *vaultState, cfg *config.Config) *nameWatch {
	w := &nameWatch{v: v, holds: dirstate.NewHolds(v.st, vaultClock), links: dirstate.NewLinkOnly(v.st, vaultClock)}
	w.cfg.Store(cfg)
	return w
}

// load reads what was kept; the keys of who waits and of who needs a link
// while the store is locked.
func (w *nameWatch) load() {
	if w == nil {
		return
	}
	log := w.v.logger()
	if err := w.holds.Load(); err != nil {
		log.Error("accounts that wait for a decision not read in full: they still wait", "err", err)
	}
	if err := w.links.Load(); err != nil {
		log.Error("accounts that start with a link alone not read", "err", err)
	}
}

// watching reports whether new accounts are looked at: not while the store is
// locked, when the names of the others are not known, and not before start.
func (w *nameWatch) watching() bool { return w.ready.Load() && w.open() }

func (w *nameWatch) open() bool {
	return w.v.own == nil && !w.v.st.Locked() && w.v.logins.Loaded()
}

// start takes the people of the copies a former version left as known, at the
// first start with the rule: they were here before it. Only who has a name
// that a block in force of another key shows waits, as the block held for that
// account until now: the blocks are read before this.
func (w *nameWatch) start() {
	if w == nil || !w.open() {
		return
	}
	v, log := w.v, w.v.logger()
	defer w.ready.Store(true)
	marks, err := v.st.Marks(namesMark)
	if err != nil || len(marks) > 0 {
		if err != nil {
			log.Error("the names of the people of former copies not read", "err", err)
		}
		return
	}
	accts, err := v.formerPeople(w.cfg.Load())
	if err != nil {
		log.Error("the names of the people of former copies not read: they are looked at like new ones", "err", err)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	all := make([]dirstate.Account, 0, len(accts))
	wait := map[string][]dirstate.Waiting{}
	for _, key := range sortedKeys(accts) {
		p := accts[key]
		var of []dirstate.Former
		for _, k := range dirstate.Formers(&p.acct, blockMemory{v.blocks}) {
			of = append(of, dirstate.Former{Key: k, Unasked: true})
		}
		if len(of) > 0 {
			wait[p.upstream] = append(wait[p.upstream], dirstate.Waiting{Account: &p.acct, Of: of})
		}
		all = append(all, p.acct)
	}
	for _, up := range sortedKeys(wait) {
		w.hold(up, wait[up]...)
	}
	err = v.logins.Note(all)
	if err == nil {
		err = v.st.Mark(namesMark)
	}
	if err != nil {
		log.Error("the names of the people of former copies not written: they are looked at like new ones", "err", err)
	}
}

// formerPeople are the accounts with a key of the copies and of the selection
// of administrators in the store, by key; cfg names their directories.
func (v *vaultState) formerPeople(cfg *config.Config) (map[string]seenAccount, error) {
	out := map[string]seenAccount{}
	add := func(up string, accts []dirstate.Account) {
		for i := range accts {
			if key := accts[i].Key(); key != "" {
				out[key] = seenAccount{acct: accts[i], upstream: up}
			}
		}
	}
	profiles, err := v.st.Keys(store.BucketReplica)
	if err != nil {
		return nil, err
	}
	for _, name := range profiles {
		rec, err := dirstate.LastReplica(v.st, name)
		if errors.Is(err, dirstate.ErrNoCopy) {
			continue
		}
		if err != nil {
			return nil, err
		}
		accts, err := vdir.LastAccounts(rec.Data)
		if err != nil {
			return nil, err
		}
		up := ""
		if p := cfg.Profiles[name]; p != nil {
			up = p.Upstream
		}
		add(up, accts)
	}
	admins, err := v.fullSelection()
	if err != nil {
		return nil, err
	}
	add(cfg.Web.Admin.UpstreamName(cfg), adminAccounts(admins))
	return out, nil
}

// blockMemory is the Memory of the first start: the blocks alone.
type blockMemory struct{ blocks *dirstate.Blocks }

func (blockMemory) Names(string) ([]string, bool) { return nil, false }
func (m blockMemory) Having(name string) []string { return m.blocks.Having(name) }
func (m blockMemory) Recorded(key string) bool    { return m.blocks.Active(key) }
func (blockMemory) Decided(_, _ string) bool      { return false }

// nameMemory is what the core keeps about the names and the records of people.
type nameMemory struct{ v *vaultState }

func (m nameMemory) Names(key string) ([]string, bool) { return m.v.logins.Names(key) }

// Having adds the names the blocks show: they outlive those of the account.
func (m nameMemory) Having(name string) []string {
	out := m.v.logins.Having(name)
	for _, k := range m.v.blocks.Having(name) {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// Recorded: what cannot be read counts as a record.
func (m nameMemory) Recorded(key string) bool {
	v := m.v
	if v.blocks.Active(key) || v.inactive.LockedKeys()[key] {
		return true
	}
	had, err := v.hadSecrets(key)
	return had || err != nil
}

func (m nameMemory) Decided(key, former string) bool { return m.v.logins.Decided(key, former) }

// toldApart reports whether what is kept of the account key tells it from
// another one that has records: it was compared with that one, or had the name
// before.
func (m nameMemory) toldApart(key string) bool {
	if slices.ContainsFunc(m.v.logins.Compared(key), m.Recorded) {
		return true
	}
	names, _ := m.Names(key)
	return slices.ContainsFunc(names, func(n string) bool {
		return slices.ContainsFunc(m.Having(n), func(k string) bool { return k != key && m.Recorded(k) })
	})
}

// there asks the directory of a about the entry with the key former.
func (w *nameWatch) there(a *dirstate.Account, former string, has upstream.Has) (bool, error) {
	scheme, _ := a.Identifier()
	id, ok, known := w.v.identifier(scheme, former)
	switch {
	case !ok:
		return false, nil // no entry of this directory has such a key
	case !known:
		return false, errNoIdentifier
	}
	return has(id)
}

// identifier is Logins.Identifier with what a block keeps: it names an account
// that was in no copy.
func (v *vaultState) identifier(s identity.Scheme, key string) (id string, ok, known bool) {
	id, ok, known = v.logins.Identifier(s, key)
	if !known {
		if b, blocked := v.blocks.Find(key); blocked && b.ID != "" {
			return b.ID, true, true
		}
	}
	return id, ok, known
}

// guard is vdir.Options.Names of an application of the directory up.
func (w *nameWatch) guard(up string) vdir.NameGuard { return nameGuard{w, up} }

type nameGuard struct {
	w  *nameWatch
	up string
}

func (g nameGuard) Held(key string) bool { return g.w.holds.Held(key) }

// Known: with the names of people out of reach nobody is looked at.
func (g nameGuard) Known(a *dirstate.Account) bool {
	return !g.w.watching() || g.w.v.logins.Known(a)
}

func (g nameGuard) Look(a *dirstate.Account, has upstream.Has) (bool, error) {
	return g.w.look(g.up, a, has)
}

// look is vdir.NameGuard.Look for an account of the directory up. An error
// means that the directory did not answer: nothing is noted, and the next
// sign-in asks again.
func (w *nameWatch) look(up string, a *dirstate.Account, has upstream.Has) (bool, error) {
	key := a.Key()
	switch {
	case key == "":
		return false, nil
	case w.holds.Held(key):
		return true, nil
	case !w.watching() || w.v.logins.Known(a):
		return false, nil
	}
	var down error
	missing, _ := dirstate.Missing(dirstate.Formers(a, nameMemory{w.v}), func(former string) (bool, error) { //nolint:errcheck // down is what counts
		ok, err := w.there(a, former, has)
		if err != nil && !errors.Is(err, errNoIdentifier) {
			down = cmp.Or(down, err)
		}
		return ok, err
	})
	if down != nil {
		return false, down
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hold(up, dirstate.Waiting{Account: a, Of: missing})
	w.note([]dirstate.Account{*a})
	return w.holds.Held(key), nil
}

// hold makes accounts of the directory up wait, but for the entries they were
// compared with already; the caller holds mu.
func (w *nameWatch) hold(up string, who ...dirstate.Waiting) {
	var wait []dirstate.Waiting
	for _, x := range who {
		key := x.Account.Key()
		x.Of = slices.DeleteFunc(slices.Clone(x.Of), func(f dirstate.Former) bool { return w.v.logins.Decided(key, f.Key) })
		if len(x.Of) > 0 {
			wait = append(wait, x)
		}
	}
	if len(wait) == 0 {
		return
	}
	fresh, err := w.holds.Add(up, wait...)
	if err != nil {
		w.v.logger().Error("accounts that wait for a decision not written: a restart forgets that they wait", "upstream", up, "err", err)
	}
	for _, a := range fresh {
		w.v.ev.Emit(events.Event{Event: events.AccountHeld, Level: events.LevelMedium, Upstream: up, Account: a.Name(),
			Data: map[string]any{"upstream": up, "reason": events.HeldName}})
	}
	if len(fresh) > 0 {
		w.v.logger().Warn("accounts have a name that belonged to another entry of the directory: each signs in once an administrator decided whether it is the same person", "upstream", up, "accounts", len(fresh))
	}
}

// note remembers the names of accounts that were looked at; the caller holds
// mu. What is not written is looked at again.
func (w *nameWatch) note(accts []dirstate.Account) {
	if err := w.v.logins.Note(accts); err != nil && !errors.Is(err, store.ErrLocked) {
		w.v.logger().Warn("names of accounts not remembered", "err", err)
	}
}

// sweep looks at the accounts a directory has, before they are served.
func (w *nameWatch) sweep(up string, accts []dirstate.Account) {
	if w == nil || !w.watching() {
		return
	}
	ctx, cancel := context.WithTimeout(w.v.ctx, formersTimeout)
	defer cancel()
	here := make(map[string]bool, len(accts))
	for i := range accts {
		here[accts[i].OwnKey()] = true
	}
	ask := w.ask.Load()
	there := func(a *dirstate.Account) func(string) (bool, error) {
		return func(former string) (bool, error) {
			switch {
			case here[former]:
				return true, nil
			case ask == nil: // the directory is not asked before the start is over
				return false, errNoIdentifier
			}
			return w.there(a, former, func(id string) (bool, error) { return (*ask)(ctx, up, a, id) })
		}
	}
	var wait []dirstate.Waiting
	var failed error
	for i := range accts {
		formers := dirstate.Formers(&accts[i], nameMemory{w.v})
		if len(formers) == 0 {
			continue
		}
		of, err := dirstate.Missing(formers, there(&accts[i]))
		wait, failed = append(wait, dirstate.Waiting{Account: &accts[i], Of: of}), cmp.Or(failed, err)
	}
	w.askAgain(up, accts, there)
	if failed != nil && !errors.Is(failed, errNoIdentifier) {
		w.v.logger().Warn("the directory did not answer about the former holders of names: the accounts that have them now wait", "upstream", up, "err", failed)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hold(up, wait...)
	w.note(accts)
}

// askAgain asks about the entries the directory did not answer about before:
// the account stops waiting for those that are there.
func (w *nameWatch) askAgain(up string, accts []dirstate.Account, there func(*dirstate.Account) func(string) (bool, error)) {
	if !w.holds.Any() {
		return
	}
	var gone []dirstate.Waiting
	back := map[string][]string{}
	for i := range accts {
		h, ok := w.holds.Find(accts[i].Key())
		if !ok || h.Pending {
			continue
		}
		var of []dirstate.Former
		for _, f := range h.Of {
			if !f.Unasked {
				continue
			}
			switch ok, err := there(&accts[i])(f.Key); {
			case err != nil:
			case ok:
				back[h.Key] = append(back[h.Key], f.Key)
			default:
				of = append(of, dirstate.Former{Key: f.Key})
			}
		}
		gone = append(gone, dirstate.Waiting{Account: &accts[i], Of: of})
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hold(up, gone...)
	if err := w.holds.SettleAll(back); err != nil {
		w.v.logger().Warn("accounts that need not wait any more still wait", "err", err)
	}
}

// forget deletes what is kept of an anonymised account: nobody waits because
// its own name passed to somebody else any less for it. With there, a directory
// still has the entry, and its own wait goes on; in proxy so does the mark of an
// account that starts with a link alone.
func (w *nameWatch) forget(key string, there bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !there || w.v.pw != nil {
		if err := w.links.Remove(key); err != nil {
			return err
		}
	}
	if there {
		return nil
	}
	return w.holds.Forget(key)
}

// held reports whether an account waits for a decision about its name.
func (w *nameWatch) held(key string) bool { return w != nil && w.holds.Held(key) }

// linkOnly reports whether the password of the directory does not stand in for
// the password of Insigno and 2FA an account lacks: it starts with a link.
func (w *nameWatch) linkOnly(key string) bool { return w != nil && w.links.Has(key) }

// linkUsed: an account used a link of an administrator.
func (v *vaultState) linkUsed(key string) {
	if err := v.names.links.Remove(key); err != nil {
		v.logger().Error("the mark of an account that started with a link not removed: its password of the directory still opens less", "err", err)
	}
}

// askDirectory is the askFunc of a generation.
func (d *daemon) askDirectory(ctx context.Context, uname string, a *dirstate.Account, id string) (bool, error) {
	u := d.upstreams[uname]
	if u == nil {
		return false, errNoSource
	}
	p := upstream.Person{DN: a.DN, Bases: d.entryBases(uname)}
	p.Scheme, p.ID = a.Identifier()
	return u.Has(ctx, p, id)
}

// pruneNames forgets the names of the accounts without records that no
// directory had for the term of a lost account (a task of the pass of
// deletion). Those of an account that shares a name with one that has records
// stay as long: without them it would wait for a decision once more.
func (v *vaultState) pruneNames(now time.Time) error {
	if v.own != nil || !v.names.watching() {
		return nil
	}
	m := nameMemory{v}
	var gone []string
	for _, key := range v.logins.Unseen(now.AddDate(0, 0, -max(v.graceDays(), 1))) {
		if !m.Recorded(key) && !v.names.held(key) && !m.toldApart(key) {
			gone = append(gone, key)
		}
	}
	return v.logins.Forget(gone...)
}

// alerts name the accounts that wait for a decision about their name: those the
// list of decisions shows.
func (w *nameWatch) alerts() []api.Alert {
	byUp := map[string]*api.Alert{}
	for _, h := range w.holds.List() {
		if h.Pending {
			continue // its directory is not known while its record cannot be read
		}
		a := byUp[h.Upstream]
		if a == nil {
			a = &api.Alert{Reason: api.RecordsNameHeld, Object: h.Upstream, Since: h.Since}
			byUp[h.Upstream] = a
		}
		a.Accounts++
		if len(a.Names) < sharedNames {
			a.Names = append(a.Names, h.Account.Name())
		}
		if h.Since.Before(a.Since) {
			a.Since = h.Since
		}
	}
	out := make([]api.Alert, 0, len(byUp))
	for _, a := range byUp {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b api.Alert) int { return strings.Compare(a.Object, b.Object) })
	return out
}
