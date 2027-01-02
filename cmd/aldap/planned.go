package main

// This file: the planned deletion (SPEC §27.5) of the personal data
// section. Every hour the core tells the section which accounts have
// no access and since when, and the section sends deletion_planned 24
// hours before a pass with steps. Once after each 03:00 local time, and
// once at the start, the pass deletes the secrets after
// privacy.grace_days and anonymises the accounts after their term; it
// purges the groups marked for deletion and the history of the own
// directory past its term, and rewrites the files of the store when
// anything was deleted. In vault and proxy mode the accounts without
// access are known from the copies of the directory only: the pass waits
// until every profile whose copy counts (tracked) keeps one synced within
// copyFresh.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/cache"
	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// plannedTicker is how often the accounts without access are read and the
// notice of a pass is checked.
const plannedTicker = time.Hour

// copyFresh bounds the age of the copies the deletion decides on.
const copyFresh = 24 * time.Hour

// blocksTimeout bounds the questions of a pass to the directories about the
// entries of blocked accounts. Those it did not reach wait for the next pass.
const blocksTimeout = 30 * time.Second

// plannedHooks are what the deletion reads of the running generation; the
// controller sets them.
type plannedHooks struct {
	// lost lists the accounts without access; ok is false when the
	// copies of the directory cannot tell.
	lost func(now time.Time) (lost []privacy.Lost, ok bool)
	// account finds the account of a key in the own directory or in the
	// copies; the zero value when neither has it.
	account func(key string) copyAccount
	// named are the keys of the accounts that have a name now.
	named func(name string) []string
	// there asks the directories whether one of them has the entry with the
	// key.
	there func(ctx context.Context, key string) (bool, error)
	// web is the web API of the core, nil without [web].
	web func() *webapi.Server
}

// deletionTask is a task of the pass that deletes data of people outside
// the section; the pass reports its count with data_deleted of kind and
// rule (TESTING 148).
type deletionTask struct {
	kind, rule string
	run        func(v *vaultState, now time.Time) (int, error)
}

// deletionTasks run in every pass after the steps of the section. The
// section reports its own deletions (secrets, anonymisation, log, closed
// requests, copies of data); the NT hashes are reported by syncNT.
var deletionTasks = []deletionTask{
	{privacy.DeletedHistory, privacy.RuleRetention, (*vaultState).pruneDirHistory},
	{privacy.DeletedGroup, privacy.RuleGrace, (*vaultState).purgeMarkedGroups},
	{privacy.DeletedSigninHistory, privacy.RuleSigninHistory, (*vaultState).pruneSignins},
	{privacy.DeletedBrowsers, privacy.RuleBrowserIdle, (*vaultState).pruneBrowsers},
	{privacy.DeletedChangeValues, privacy.RuleChangeValues, (*vaultState).pruneValues},
}

// plannedLoop reads the accounts without access and runs the pass.
func (v *vaultState) plannedLoop(ctx context.Context) {
	t := time.NewTicker(plannedTicker)
	defer t.Stop()
	for {
		v.plannedTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// plannedTick is one turn of plannedLoop.
func (v *vaultState) plannedTick(ctx context.Context) {
	h := v.planned.Load()
	if h == nil {
		return // the daemon is starting
	}
	v.tidyEventsFile()
	if v.st.Locked() {
		return
	}
	p := v.section()
	if p == nil {
		v.passMu.Lock()
		v.signinPass(v.now())
		v.passMu.Unlock()
		return
	}
	v.passMu.Lock()
	defer v.passMu.Unlock()
	log := v.logger()
	now := v.now()
	ok := v.trackLost(p, h, now)
	if err := p.NotifyPlanned(); err != nil {
		log.Warn("planned deletion: notice not sent", "err", err)
	}
	if !ok {
		log.Debug("planned deletion waits: the copies of the directory are not current")
		return
	}
	if !v.passAt.IsZero() && privacy.NextPass(v.passAt.Add(time.Second)).After(now) {
		return
	}
	v.runPass(ctx, p, h, now)
}

// trackLost records who has no access now; false when the copies of the
// directory do not tell it. The caller holds passMu.
func (v *vaultState) trackLost(p *privacy.Service, h *plannedHooks, now time.Time) bool {
	lost, ok := h.lost(now)
	if !ok {
		return false
	}
	if _, _, err := p.Track(lost, true); err != nil {
		v.logger().Warn("planned deletion: accounts without access not recorded", "err", err)
		return false
	}
	return true
}

// runPass runs a pass of deletion. The caller holds passMu.
func (v *vaultState) runPass(ctx context.Context, p *privacy.Service, h *plannedHooks, now time.Time) {
	log := v.logger()
	ask, cancel := context.WithTimeout(ctx, blocksTimeout)
	defer cancel()
	res, err := p.Pass(ask, eraser{v: v, web: h.web})
	if err != nil {
		log.Warn("planned deletion: pass not run", "err", err)
		return
	}
	v.passAt = now
	deleted := res.Deleted()
	for _, t := range deletionTasks {
		n, err := t.run(v, now)
		if err != nil {
			log.Warn("planned deletion: task not run", "kind", t.kind, "err", err)
			continue
		}
		if n > 0 {
			p.ReportDeleted(t.kind, n, t.rule)
			deleted = true
		}
	}
	if res.Held > 0 {
		log.Warn("planned deletion held: an administrator confirms it in the admin panel", "accounts", res.Held)
	}
	if deleted {
		v.compact()
	}
}

// compact rewrites the files of the store after a deletion: the deleted
// values are not left in them (SPEC §27.5). A check of the logs reads them
// for long, and a rewriting that waited for it in the store would hold
// every sign-in meanwhile: it waits here instead.
func (v *vaultState) compact() {
	v.filesMu.Lock()
	defer v.filesMu.Unlock()
	if err := v.st.Compact(); err != nil {
		v.logger().Warn("store files not rewritten after a deletion", "err", err)
	}
}

func (v *vaultState) pruneDirHistory(now time.Time) (int, error) {
	if v.dir == nil {
		return 0, nil
	}
	return v.dir.PruneHistory(privacy.RetentionCut(now))
}

func (v *vaultState) purgeMarkedGroups(now time.Time) (int, error) {
	if v.dir == nil {
		return 0, nil
	}
	p := v.section()
	if p == nil {
		return 0, nil
	}
	grace, _, err := p.DeletionTerms()
	if err != nil {
		return 0, err
	}
	return v.dir.PurgeGroups(now.AddDate(0, 0, -grace))
}

// eraser deletes what the section does not keep itself.
type eraser struct {
	v   *vaultState
	web func() *webapi.Server
}

// LostAccess implements privacy.Executor. The own directory answers for
// this moment; with an upstream the list was compared with the copies of
// the directory just before (trackLost).
func (e eraser) LostAccess(_ context.Context, p privacy.Planned) (bool, error) {
	if e.v.dir == nil || p.DirID == "" {
		return true, nil
	}
	return e.v.dir.LostAccess(p.DirID)
}

// DeleteSecrets deletes the own password with its history and NT hash,
// the 2FA secrets of the account and of the panel, the links, the trusted
// browsers, the connected systems, the web sessions and the sign-in
// counters. Whoever had a password or 2FA starts with a link if they come back
// (SPEC §50.3): noted before anything is deleted.
func (e eraser) DeleteSecrets(_ context.Context, p privacy.Planned) error {
	if e.v.own == nil {
		if err := e.v.markErased(p.ID); err != nil {
			return err
		}
	}
	if _, err := e.v.twofa.DeleteSecrets(p.ID, adminKeyPrefix+p.ID); err != nil {
		return err
	}
	if _, err := e.v.browsers.Forget(p.ID); err != nil {
		return err
	}
	if err := e.v.systems.Forget(p.ID); err != nil {
		return err
	}
	if e.web != nil {
		if w := e.web(); w != nil {
			w.ForgetAccount(p.ID, p.Account)
		}
	}
	return nil
}

// markErased notes that an account loses its password of Insigno or 2FA.
func (v *vaultState) markErased(key string) error {
	had, err := v.hadSecrets(key)
	if err != nil || !had {
		return err
	}
	return v.names.links.Add(key)
}

// Anonymise deletes the secrets and the block of the account and, in
// standalone, its entry of the own directory, last: until then the next
// pass finds the user again. Nothing is deleted while a directory does not say
// whether what refuses the entry stays.
func (e eraser) Anonymise(ctx context.Context, p privacy.Planned) error {
	stays, err := e.v.refusalStays(ctx, p.ID)
	if err != nil {
		return err
	}
	if err := e.DeleteSecrets(ctx, p); err != nil {
		return err
	}
	if e.v.blocks != nil {
		end := func() error { _, err := e.v.blocks.Forget(p.ID); return err }
		if stays {
			end = func() error { return e.v.blocks.Leave(p.ID) }
		}
		if err := end(); err != nil {
			return err
		}
	}
	// The sign-in history names the account (SPEC §38.5); the record of
	// lost access still holds the names of the records without a key.
	if err := e.v.forgetSignins(p.ID, e.v.signinNames(p)); err != nil {
		return err
	}
	// Nothing says any more that the account had secrets or, once the entry is
	// gone, waited for a decision (SPEC §50.3).
	if err := e.v.names.forget(p.ID, stays); err != nil {
		return err
	}
	// The record of lost access and the mark of activity name the
	// account too (SPEC §32.3).
	if err := e.v.forgetLost(p.ID, stays); err != nil {
		return err
	}
	if e.v.dir != nil && p.DirID != "" {
		if err := e.v.dir.Anonymise(p.DirID, p.Since); err != nil {
			return err
		}
		// A change of the directory meanwhile noted its names again.
		return e.v.logins.Forget(p.ID)
	}
	return nil
}

// refusalStays reports whether the block of an anonymised account and its wait
// for a decision outlive its other records: as long as a directory has the
// entry, whoever has access to it is refused (SPEC §50.2, rule 9; §50.3). In
// proxy, where an account in no copy may have signed in all the while, the mark
// of one that starts with a link alone does so too.
func (v *vaultState) refusalStays(ctx context.Context, key string) (bool, error) {
	if v.blocks == nil || v.own != nil {
		return false, nil
	}
	_, refused := v.blocks.Find(key)
	refused = refused || v.names.held(key)
	if !refused && v.pw == nil {
		var err error
		if refused, err = v.hadSecrets(key); err != nil {
			return false, err
		}
	}
	if !refused {
		return false, nil
	}
	h := v.planned.Load()
	if h == nil || h.there == nil {
		return false, errNoSource
	}
	there, err := h.there(ctx, key)
	if err != nil {
		return false, fmt.Errorf("the entry of an account that is refused not looked up: %w", err)
	}
	return there, nil
}

// entryThere asks every directory whether it has the entry with the key. An
// entry nothing says how to look for counts as there.
func (d *daemon) entryThere(ctx context.Context, key string) (bool, error) {
	v := d.state.vault
	rec, lost, err := dirstate.LoadLost(v.st, key)
	if err != nil {
		return false, err
	}
	blk, _ := v.blocks.Find(key)
	var failed error
	for _, name := range sortedKeys(d.upstreams) {
		p := upstream.Person{DN: cmp.Or(rec.Account.DN, blk.DN), Scheme: identity.Of(d.cfg.Upstreams[name].Kind), Bases: d.entryBases(name)}
		id, ok, known := v.identifier(p.Scheme, key)
		if !known && lost {
			_, id = rec.Account.Identifier()
			known = id != ""
		}
		switch {
		case !ok:
			continue // no entry of this directory has such a key
		case !known:
			return true, nil
		}
		p.ID = id
		_, err := d.upstreams[name].ReadPerson(ctx, p)
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, upstream.ErrNotThere):
			failed = cmp.Or(failed, err)
		}
	}
	return false, failed
}

// secretKeys returns the keys with secrets, the panel 2FA under the key of
// its account.
func (v *vaultState) secretKeys() (map[string]bool, error) {
	keys, err := v.twofa.SecretKeys()
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(keys))
	for k := range keys {
		out[strings.TrimPrefix(k, adminKeyPrefix)] = true
	}
	return out, nil
}

// lostAccounts lists the accounts without access for the section.
func (c *controller) lostAccounts(now time.Time) ([]privacy.Lost, bool) {
	d := c.daemon()
	v := d.state.vault
	if v.section() == nil || v.st.Locked() {
		return nil, false
	}
	secrets, err := v.secretKeys()
	if err != nil {
		v.logger().Warn("planned deletion: secrets not read", "err", err)
		return nil, false
	}
	if v.dir != nil {
		return v.lostOwn(now, secrets)
	}
	return d.lostVault(v, now, secrets)
}

// lostOwn lists the users of the own directory that cannot sign in.
func (v *vaultState) lostOwn(now time.Time, secrets map[string]bool) ([]privacy.Lost, bool) {
	nas, err := v.dir.NoAccess(now)
	if err != nil {
		v.logger().Warn("planned deletion: own directory not read", "err", err)
		return nil, false
	}
	out := make([]privacy.Lost, 0, len(nas))
	for _, n := range nas {
		key := identity.UUIDKey(n.ID)
		cause := privacy.CauseAccess
		if n.Marked {
			cause = privacy.CauseMarked
		}
		out = append(out, privacy.Lost{Key: key, Account: n.Login, Name: n.Name, DirID: n.ID, Cause: cause, Since: n.Since, Secrets: secrets[key]})
	}
	return out, true
}

// tracked reports whether the copy of a profile tells who lost access: in
// vault mode every profile keeps one; in proxy mode those that check a
// 2FA code do, and the core keeps data of their people only.
func (d *daemon) tracked(sp *servedProfile) bool {
	return d.cfg.Server.Mode == "vault" || sp.cfg.DirectoryCode()
}

// copiesFresh reports whether every tracked profile has a copy of the
// directory read from it within copyFresh: only then can the copies tell an
// account that lost its access.
func (d *daemon) copiesFresh(now time.Time) bool {
	n := 0
	for _, sp := range d.profiles {
		if !d.tracked(sp) {
			continue
		}
		if sp.cache == nil || sp.cache.replica == nil {
			return false
		}
		s := sp.cache.replica.Snapshot()
		if s == nil || s.Source != cache.SourceUpstream || now.Sub(s.At) > copyFresh {
			return false
		}
		n++
	}
	return n > 0
}

// lostVault lists the accounts with records in the store that are
// disabled or past their end in a copy, or in no copy. It answers only
// when every tracked profile keeps a copy synced with the directory within
// copyFresh: otherwise nobody's absence is known. In proxy mode a block
// alone does not count: the person may use a profile without a copy. One left
// of an erased account does, until the entry is gone.
func (d *daemon) lostVault(v *vaultState, now time.Time, secrets map[string]bool) ([]privacy.Lost, bool) {
	if !d.copiesFresh(now) {
		return nil, false
	}
	known := make(map[string]bool, len(secrets))
	for k := range secrets {
		known[k] = true
	}
	buckets := []string{store.BucketNoticeAcks, store.BucketActivity, store.BucketAccessLost, store.BucketNameHeld, store.BucketLinkOnly}
	if v.pw != nil {
		buckets = append(buckets, store.BucketBlocks)
	} else {
		for _, k := range v.blocks.Left() {
			known[k] = true
		}
	}
	for _, b := range buckets {
		keys, err := v.st.Keys(b)
		if err != nil {
			v.logger().Warn("planned deletion: records not read", "err", err)
			return nil, false
		}
		for _, k := range keys {
			known[k] = true
		}
	}
	records, err := v.lostRecords()
	if err != nil {
		v.logger().Warn("planned deletion: records not read", "err", err)
		return nil, false
	}
	unsure := v.unsure()
	inCopy := map[string]dirstate.Account{}
	names := map[string]string{}
	for _, ca := range d.copyAccounts() {
		k := ca.acct.Key()
		inCopy[k] = ca.acct
		names[k] = ca.acct.Name()
	}
	v.namesMu.Lock()
	defer v.namesMu.Unlock()
	before := v.lastNames
	// An account that left the copies keeps the name it had there while
	// the core holds data of it; one that waits for a decision and was in none
	// has the name it waits with.
	for k := range known {
		if _, ok := names[k]; ok {
			continue
		}
		name := before[k]
		if h, ok := v.names.holds.Find(k); ok {
			name = cmp.Or(name, h.Account.Name())
		}
		if name != "" {
			names[k] = name
		}
	}
	v.lastNames = names
	out := make([]privacy.Lost, 0)
	for k := range known {
		l := privacy.Lost{Key: k, Cause: privacy.CauseAccess, Secrets: secrets[k], Account: names[k], Waits: unsure[k]}
		if a, ok := inCopy[k]; ok {
			if !lostInCopy(&l, a, now) {
				continue
			}
		} else if r, ok := records[k]; ok && r.Apps {
			lostOutside(&l, r, now)
		}
		out = append(out, l)
	}
	return out, true
}

// lostInCopy fills the loss of access of an account of a copy; false when
// the copy lets it sign in.
func lostInCopy(l *privacy.Lost, a dirstate.Account, now time.Time) bool {
	reason := a.Refusal(now, false)
	if reason == "" {
		return false
	}
	l.Account = a.Name()
	if t, ok := a.ExpiresAt(); ok && reason == dirstate.ReasonExpired {
		l.Since = t
	}
	return true
}

// lostOutside fills the loss of access of an account that left the
// copies (SPEC §32.3): an account past its end counts from it, as in a
// copy.
func lostOutside(l *privacy.Lost, r dirstate.LostAccount, now time.Time) {
	if t, ok := r.Account.ExpiresAt(); ok && !t.After(now) {
		l.Since = t
	}
	if l.Account == "" {
		l.Account = r.Account.Name()
	}
}

// PlannedDeletion implements api.Privacy and webapi.Privacy.
func (c *controller) PlannedDeletion(context.Context) (privacy.PlannedView, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.PlannedView{}, err
	}
	out, err := p.Planned()
	return out, privacyAPIError(err)
}

// PostponeDeletion implements api.Privacy and webapi.Privacy.
func (c *controller) PostponeDeletion(ctx context.Context, id string, in api.PlannedPostpone, by string) (privacy.Planned, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.Planned{}, err
	}
	out, err := p.Postpone(id, in.Days, in.Reason, by)
	if err != nil {
		return out, privacyAPIError(err)
	}
	// The plan keeps the accounts by their keys.
	c.daemon().recordData(ctx, id, privacy.LogEntry{Action: privacy.ActPostpone, What: []string{out.Step}})
	return out, nil
}

// ConfirmHeldDeletion implements api.Privacy and webapi.Privacy.
func (c *controller) ConfirmHeldDeletion(ctx context.Context, token, by string) (api.HeldResult, error) {
	v, p, err := c.privacyStore()
	if err != nil {
		return api.HeldResult{}, err
	}
	v.passMu.Lock()
	defer v.passMu.Unlock()
	d := c.daemon()
	// Access given back since the last check of the hour counts.
	if h := v.planned.Load(); h == nil || !v.trackLost(p, h, v.now()) {
		return api.HeldResult{}, privacy.ErrCopiesStale
	}
	ask, cancel := context.WithTimeout(ctx, blocksTimeout)
	defer cancel()
	res, err := p.ConfirmHeld(ask, token, eraser{v: v, web: d.state.web.Load})
	if err != nil {
		return api.HeldResult{}, privacyAPIError(err)
	}
	v.logger().Info("held deletion confirmed", "by", by, "secrets", res.Secrets, "anonymised", res.Anonymised, "skipped", res.Skipped)
	if res.Deleted() {
		v.compact()
	}
	return api.HeldResult{Secrets: res.Secrets, Anonymised: res.Anonymised, Skipped: res.Skipped}, nil
}
