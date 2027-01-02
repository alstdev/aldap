package main

// This file: the events in the store (SPEC §38.5, §47.6). With [store] the
// core keeps the sign-in history, which is the sign-ins, their refusals, the
// locks and their removal, and every other event the page of events shows,
// for privacy.signin_history_days days; it reads the event bus outside the
// path of a bind. The pass of deletion (planned.go) deletes
// the records past the term, with data_deleted and a rewrite of the
// files of the store; in proxy, without the section of personal data,
// the same pass runs for the history alone. Anonymisation removes the
// names of the person from the history. A record belongs to the account
// with its record key, so a login given to another person takes nothing of
// the former holder with it.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/ratelimit"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// The controller answers the selections of sign-ins of the API.
var _ api.SigninHistory = (*controller)(nil)

// signinQueue is the bus subscription size of the sign-in history,
// eventQueue the one of the other events: a flood of one takes nothing of
// the other.
const (
	signinQueue = 8192
	eventQueue  = 2048
)

// signinState is the history of a store.
type signinState struct {
	h    *signin.History
	days atomic.Int64
	cfg  atomic.Pointer[config.Config]
	// passAt is the last pass of proxy (without the section).
	passAt time.Time
}

// openSignins starts the history of the store over the records of bus,
// those it holds already included; keyOf finds the record key of the account
// a name denotes.
func (v *vaultState) openSignins(bus *events.Bus, keyOf func(profile, name string) string) {
	s := &signinState{}
	s.days.Store(-1) // unknown until the configuration is committed: the records wait
	logins, before := bus.Follow(signinQueue, signin.Kinds...)
	others, more := bus.Follow(eventQueue, slices.DeleteFunc(signin.Kept(), func(k string) bool { return signin.ResultOf(k) != "" })...)
	s.h = signin.New(v.st, signin.Options{Now: v.now, Days: func() int { return int(s.days.Load()) }, Logger: v.log,
		KeyOf:  func(r *events.Record) string { return keyOf(r.Profile, r.Subject) },
		Missed: func() uint64 { return logins.Dropped() + others.Dropped() }})
	v.history = s
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		defer logins.Close()
		defer others.Close()
		for _, r := range append(before, more...) {
			s.h.Note(r)
		}
		s.h.Run(v.ctx, logins.C, others.C)
	}()
}

// configureSignins follows cfg.
func (v *vaultState) configureSignins(cfg *config.Config) {
	if v.history == nil {
		return
	}
	v.history.cfg.Store(cfg)
	v.noteLogDays()
}

// noteLogDays reads the terms of the sign-in history and of the log of
// values in force: after the start, an unlock, a reload and a change in
// the console or the API.
func (v *vaultState) noteLogDays() {
	if v.history == nil {
		return
	}
	cfg := v.history.cfg.Load()
	if cfg == nil {
		return
	}
	t := v.privacyTerms(cfg)
	if v.history.days.Swap(int64(t.SigninHistoryDays)) == 0 {
		v.noteOwnLogins()
	}
	if v.values != nil {
		v.values.days.Store(int64(t.ChangeValuesDays))
	}
	// A seal holds the terms.
	v.seals.wake()
}

// signinDays is privacy.signin_history_days in force; -1 before the
// configuration is known.
func (v *vaultState) signinDays() int {
	if v.history == nil {
		return 0
	}
	return int(v.history.days.Load())
}

// pruneSignins deletes the records of the history past the term; with 0
// days every record, and the former logins of the own directory with them:
// those of another one tell a name that belonged to somebody else (SPEC
// §50.3), and go with their accounts (a task of the pass of deletion).
func (v *vaultState) pruneSignins(now time.Time) (int, error) {
	days := v.signinDays()
	if days < 0 {
		return 0, nil
	}
	if days == 0 && v.own != nil {
		if err := v.logins.Clear(); err != nil {
			return 0, err
		}
	}
	if err := v.pruneNames(now); err != nil {
		return 0, err
	}
	return v.history.h.Prune(now, days)
}

// loadLogins reads the names the accounts had, for the sign-ins under a
// former one; with the store locked the unlock does it.
func (v *vaultState) loadLogins() {
	if err := v.logins.Load(); err != nil && !errors.Is(err, store.ErrLocked) {
		v.logger().Error("former logins not read: a sign-in under one is of no account, and an entry that gets the name of a former one is not recognized by it", "err", err)
	}
}

// noteLogins remembers the names of the accounts of the own directory (SPEC
// §38.5): where Insigno erases people and keeps the sign-in history. Those of
// another directory are looked at first (nameWatch).
func (v *vaultState) noteLogins(accts []dirstate.Account) {
	if v.section() == nil || v.signinDays() == 0 {
		return
	}
	if err := v.logins.Note(accts); err != nil && !errors.Is(err, store.ErrLocked) {
		v.logger().Warn("names of the accounts not remembered: a sign-in under a former login is of no account", "err", err)
	}
}

// signinPass is the pass of deletion without the section of personal data
// (proxy with [store]): the history, the trusted browsers, the log of
// values and the log of actions with personal data, once after each 03:00
// local time, and once at the start.
func (v *vaultState) signinPass(now time.Time) {
	s := v.history
	if s == nil || (!s.passAt.IsZero() && privacy.NextPass(s.passAt.Add(time.Second)).After(now)) {
		return
	}
	n, err := v.pruneSignins(now)
	if err != nil {
		v.logger().Warn("sign-in history: pass of deletion not run", "err", err)
		return
	}
	v.priv.ReportDeleted(privacy.DeletedSigninHistory, n, privacy.RuleSigninHistory)
	idle, err := v.pruneBrowsers(now)
	if err != nil {
		v.logger().Warn("trusted browsers: pass of deletion not run", "err", err)
		return
	}
	v.priv.ReportDeleted(privacy.DeletedBrowsers, idle, privacy.RuleBrowserIdle)
	values, err := v.pruneValues(now)
	if err != nil {
		v.logger().Warn("log of values: pass of deletion not run", "err", err)
		return
	}
	v.priv.ReportDeleted(privacy.DeletedChangeValues, values, privacy.RuleChangeValues)
	logs, err := v.priv.PruneLog(now)
	if err != nil {
		v.logger().Warn("log of actions with personal data: pass of deletion not run", "err", err)
	} else {
		s.passAt = now
	}
	if n+idle+values+logs > 0 {
		v.compact()
	}
}

// tidyEventsFile deletes the files of [events.file] past the term of the
// events (SPEC §47.6): also with the store locked, for they are not in it.
func (v *vaultState) tidyEventsFile() {
	if err := v.seals.bus.TidyFile(v.now(), func(n int) events.Event {
		return privacy.DeletedEvent(privacy.DeletedEventsFile, n, privacy.RuleSigninHistory)
	}); err != nil {
		v.logger().Error("files of events past their term not deleted", "err", err)
	}
}

// forgetSignins removes an anonymised account from the history: the
// records with its key, and those without a key under names, the names it
// signed in with.
func (v *vaultState) forgetSignins(key string, names []string) error {
	if v.history == nil {
		return nil
	}
	q := signin.Query{Accounts: names, Keys: []string{key}}
	for _, n := range names {
		if h, ok := v.accountHash(n); ok {
			q.Hashes = append(q.Hashes, h)
		}
	}
	_, err := v.history.h.Forget(q)
	return err
}

// noteOwnLogins is noteLogins for the own directory once the names of its
// people begin to matter: a later change of it may be a rename. The copies
// of another directory come with every sync.
func (v *vaultState) noteOwnLogins() {
	if x := v.ownIndex(); x != nil {
		v.noteLogins(x.accts)
	}
}

// signinKey is the record key of the account the name of a sign-in
// denotes: the one that has it now, else the last one that had it. "" when
// there is none, or several accounts have it now.
func (d *daemon) signinKey(profile, name string) string {
	upstream := ""
	for _, sp := range d.profiles {
		if profile != "" && sp.name == profile {
			// A DN of the profile names the user of its RDN.
			name, upstream = sp.dir.BindAccount(name), sp.cfg.Upstream
		}
	}
	keys := d.namedNow(profile, name)
	switch {
	case len(keys) == 1:
		return keys[0]
	case len(keys) > 1 || d.state.vault == nil:
		return ""
	}
	names := []string{name}
	switch own := d.state.vault.ownIndex() != nil; {
	case !own:
		names = append(names, ratelimit.AccountKey(name))
	case !strings.Contains(name, "="):
		// The own directory has no realms: only a domain is left out.
		names[0] = name[strings.LastIndex(name, `\`)+1:]
	}
	key := d.state.vault.logins.Owner(names...)
	if key == "" || !d.formerOf(key, profile, upstream) {
		return ""
	}
	return key
}

// namedNow are the record keys of the accounts that have the name of a
// sign-in now: in the copy of the profile, when it has one, else in all the
// copies. It reads the indexes of the copies.
func (d *daemon) namedNow(profile, name string) []string {
	var keys []string
	if x := d.state.vault.ownIndex(); x != nil {
		for _, i := range x.allNamed(name) {
			keys = append(keys, x.accts[i].Key())
		}
		return keys
	}
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil || (profile != "" && sp.name != profile) {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		for _, a := range vdir.ReplicaAccountsNamed(data, ratelimit.AccountKey(name), strings.TrimSpace(name)) {
			if k := a.Key(); !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

// formerOf reports whether a sign-in of the profile may be of the account
// key by a former name: an account of another directory server is somebody
// else, one in no copy any more is not.
func (d *daemon) formerOf(key, profile, upstream string) bool {
	if profile == "" || d.state.vault.ownIndex() != nil {
		return true
	}
	elsewhere := false
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		if _, ok := vdir.ReplicaAccount(data, key); ok {
			if sp.cfg.Upstream == upstream {
				return true
			}
			elsewhere = true
		}
	}
	return !elsewhere
}

// signinNames are the names an account to anonymise signed in with: the
// login of the plan, the names of its record of lost access and of its
// entry of the own directory, and its former ones that nobody else has now.
func (v *vaultState) signinNames(p privacy.Planned) []string {
	names := addNames(nil, p.Account)
	if l, ok, err := dirstate.LoadLost(v.st, p.ID); err == nil && ok {
		names = addNames(names, signinNamesOf(&l.Account)...)
	}
	if v.dir != nil && p.DirID != "" {
		if u, err := v.dir.User(p.DirID); err == nil {
			names = addNames(names, u.UID, u.Mail, u.DN)
		}
	}
	hooks := v.planned.Load()
	for _, n := range v.logins.Of(p.ID) {
		if hooks == nil || hooks.named == nil || !slices.ContainsFunc(hooks.named(n), func(k string) bool { return k != p.ID }) {
			names = addNames(names, n)
		}
	}
	return names
}

// accountHash is the name as events.hash_accounts writes it.
func (v *vaultState) accountHash(name string) (string, bool) {
	if v.bus == nil {
		return "", false
	}
	return v.bus.AccountHash(name)
}

// PrepareSignins implements api.SigninHistory: a selection by a person
// takes every name of the account found in the copies of the directory or
// among those that left them, and their hashes with events.hash_accounts;
// it is an entry of the log of actions with personal data (SPEC §27.6),
// and without that entry there is no answer.
func (c *controller) PrepareSignins(ctx context.Context, q signin.Query) (signin.Query, error) {
	q, _, err := c.prepareSignins(ctx, q, privacy.ActView)
	return q, err
}

// prepareSignins completes a selection by a person like PrepareSignins
// and records act in the log; it returns the keys of that log.
func (c *controller) prepareSignins(ctx context.Context, q signin.Query, act string) (signin.Query, []string, error) {
	if len(q.Accounts) == 0 {
		return q, nil, nil
	}
	d := c.daemon()
	v := d.state.vault
	names := slices.Clone(q.Accounts)
	if ca, err := d.findCopyAccount(q.Accounts[0]); err == nil {
		names, q.Keys = addNames(names, signinNamesOf(&ca.acct)...), []string{ca.acct.Key()}
	} else if v != nil {
		a, ok, err := v.lostNamed(q.Accounts[0])
		if err != nil {
			return q, nil, vaultAPIError(err)
		}
		if ok {
			names, q.Keys = addNames(names, signinNamesOf(&a)...), []string{a.Key()}
		}
	}
	q.Accounts = names
	q.Hashes = d.signinHashes(names)
	if v == nil || v.plog == nil {
		return q, nil, nil
	}
	keys := q.Keys
	if len(keys) == 0 {
		var err error
		if keys, err = d.signinOwners(v, &q); err != nil {
			return q, nil, vaultAPIError(err)
		}
	}
	return q, keys, d.recordRead(ctx, privacy.LogEntry{Action: act, What: []string{whatSigninHistory}}, keys...)
}

// signinNamesOf are the names an account of a copy signs in with.
func signinNamesOf(a *dirstate.Account) []string {
	return addNames(nil, a.Name(), a.SAM, a.UPN, a.DN)
}

// addNames adds the names not empty and not yet in names, case ignored.
func addNames(names []string, more ...string) []string {
	for _, n := range more {
		if n != "" && !slices.ContainsFunc(names, func(x string) bool { return strings.EqualFold(x, n) }) {
			names = append(names, n)
		}
	}
	return names
}

// signinHashes are the names as events.hash_accounts writes them.
func (d *daemon) signinHashes(names []string) []string {
	var out []string
	for _, n := range names {
		if h, ok := d.state.bus.AccountHash(n); ok {
			out = append(out, h)
		}
	}
	return out
}

// SignIns implements webapi.Panel: the selection of the console, from
// the history kept in the store or from the buffer of events.
func (c *controller) SignIns(ctx context.Context, q signin.Query, export bool) (webapi.SigninList, error) {
	act := privacy.ActView
	if export {
		act = privacy.ActExport
	}
	q, done, err := c.prepareSignins(ctx, q, act)
	if err != nil {
		return webapi.SigninList{}, err
	}
	recs, kept, err := c.FindSignins(q)
	if err != nil {
		return webapi.SigninList{}, err
	}
	out := webapi.SigninList{Source: api.EventsFromHistory, Records: recs}
	if !kept {
		out.Source, out.Records = api.EventsFromBuffer, signin.Recent(c.daemon().state.bus, &q)
	}
	if out.Records == nil {
		out.Records = []events.Record{}
	}
	if export {
		if err := c.daemon().recordSigninExport(ctx, out.Records, done); err != nil {
			return webapi.SigninList{}, err
		}
	}
	return out, nil
}

// recordSigninExport writes an entry of the export of the sign-in history
// in the log of everybody recs has sign-ins of (SPEC §38.5); done are the
// keys already recorded.
func (d *daemon) recordSigninExport(ctx context.Context, recs []events.Record, done []string) error {
	v := d.state.vault
	if v == nil || v.plog == nil {
		return nil
	}
	keys, err := d.signinKeys(v, recs)
	if err != nil {
		return vaultAPIError(err)
	}
	keys = slices.DeleteFunc(keys, func(k string) bool { return slices.Contains(done, k) })
	return d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActExport, What: []string{whatSigninHistory}}, keys...)
}

// cardSignins is how many sign-ins the card of an account shows.
const cardSignins = 20

// cardSignins are the newest sign-ins of an account for its card and
// where they come from; the view of the card records them.
func (c *controller) cardSignins(ca *copyAccount) ([]events.Record, string) {
	d := c.daemon()
	names := signinNamesOf(&ca.acct)
	q := signin.Query{Accounts: names, Hashes: d.signinHashes(names), Keys: []string{ca.acct.Key()}, Limit: cardSignins}
	recs, kept, err := c.FindSignins(q)
	if err != nil {
		d.log.Warn("sign-in history: the card shows the recent events", "err", err)
	}
	if !kept || err != nil {
		return signin.Recent(d.state.bus, &q), api.EventsFromBuffer
	}
	if recs == nil {
		recs = []events.Record{}
	}
	return recs, api.EventsFromHistory
}

// whatSigninHistory names the sign-in history in the log of actions with
// personal data.
const whatSigninHistory = "signin_history"

// FindSignins implements api.SigninHistory: the events kept in the store
// that q selects; kept is false without them.
func (c *controller) FindSignins(q signin.Query) ([]events.Record, bool, error) {
	v := c.daemon().state.vault
	if v == nil || v.history == nil || !v.history.h.Kept() {
		return nil, false, nil
	}
	v.history.h.CatchUp(v.ctx)
	recs, err := v.history.h.Find(q)
	if errors.Is(err, store.ErrLocked) {
		return nil, false, nil
	}
	return recs, err == nil, err
}
