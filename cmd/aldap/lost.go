package main

// This file: the accounts that left the copies of the directory or the
// selection of administrators (SPEC §32.3). An account without traces of
// activity in ALDAP leaves the store with the sync that left it out: its
// entries of collection are deleted and data_deleted counts it, without
// names. An account with traces gets a record of lost access: its state
// is looked up in the directory by its key, the profiles refuse its bind
// with that reason, the console lists it, and its data follow SPEC
// §27.5. The core also keeps the marks of activity the traces are read
// from.

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vdir"
)

// Point lookups of the lost accounts: how often the loop runs, how long a
// state is trusted, and how many accounts one turn looks up.
const (
	lostLookupInterval = 5 * time.Minute
	lostRecheck        = 24 * time.Hour
	lostBatch          = 100
	// lostLookupTimeout bounds the lookups a sync runs at once.
	lostLookupTimeout = 15 * time.Second
)

// seenAccount is an account of the copies as the last pass saw it.
type seenAccount struct {
	acct     dirstate.Account
	upstream string
	profiles []string
}

// lostIndex finds the lost accounts with a known reason by the key or the
// name a bind gives: "k:" key, "n:" lower-case name, "d:" canonical DN.
type lostIndex struct {
	m map[string]string
}

// touch marks an action of the account (SPEC §32.3); console marks a
// sign-in to the console. A store that cannot write keeps no mark: the
// action itself is in the events.
func (v *vaultState) touch(key string, console bool) {
	if v == nil || v.activity == nil || key == "" || v.st.Locked() {
		return
	}
	if err := v.activity.Touch(key, console); err != nil && !errors.Is(err, store.ErrLocked) {
		v.logger().Debug("mark of activity not written", "err", err)
	}
}

// activityOf returns the mark of activity of an account (ok = it has one).
func (v *vaultState) activityOf(key string) (dirstate.Mark, bool) {
	if v == nil || v.activity == nil || key == "" || v.st.Locked() {
		return dirstate.Mark{}, false
	}
	m, ok, err := v.activity.Get(key)
	if err != nil {
		return dirstate.Mark{}, false
	}
	return m, ok
}

// addSeen adds the accounts of one copy.
func addSeen(m map[string]seenAccount, upstream, profile string, data any) {
	for _, a := range vdir.ReplicaAccounts(data) {
		k := a.OwnKey()
		if k == "" {
			continue
		}
		s, ok := m[k]
		if !ok {
			s = seenAccount{acct: a, upstream: upstream}
		}
		if !slices.Contains(s.profiles, profile) {
			s.profiles = append(s.profiles, profile)
			slices.Sort(s.profiles)
		}
		m[k] = s
	}
}

// seenAccounts adds the accounts of a copy read from disk to the ones the
// next pass compares with: an account it has and a newer copy has not
// left the copy (SPEC §32.3, the same pass after an update).
func (v *vaultState) seenAccounts(upstream, profile string, data any) {
	v.lostMu.Lock()
	defer v.lostMu.Unlock()
	if v.seen == nil {
		v.seen = map[string]seenAccount{}
	}
	addSeen(v.seen, upstream, profile, data)
}

// copiesNow returns the accounts of every copy of the running generation;
// ok is false while a copy is missing: then nobody's absence is known.
func (v *vaultState) copiesNow() (map[string]seenAccount, bool) {
	v.repMu.Lock()
	disks := append([]*replicaDisk(nil), v.replicas...)
	v.repMu.Unlock()
	if len(disks) == 0 {
		return nil, false
	}
	out := map[string]seenAccount{}
	for _, p := range disks {
		if p.rep == nil {
			return nil, false
		}
		data, _, ok := p.rep.Current()
		if !ok {
			return nil, false
		}
		addSeen(out, p.upstream, p.profile, data)
	}
	return out, true
}

// unsure are the keys of the accounts the copies cannot tell about (SPEC
// §50.2, rule 9): an entry with a name of the account has no identifier, or
// its own identifier stands in two places. Nobody knows whether such an
// account is gone: nothing is recorded, and the deletion of its data waits.
func (v *vaultState) unsure() map[string]bool {
	v.repMu.Lock()
	disks := slices.Clone(v.replicas)
	v.repMu.Unlock()
	out := map[string]bool{}
	for _, p := range disks {
		if p.rep == nil {
			continue
		}
		data, _, ok := p.rep.Current()
		if !ok {
			continue
		}
		for _, a := range vdir.ReplicaAccounts(data) {
			switch {
			case a.Shared:
				out[a.OwnKey()] = true
			case a.NoID:
				for _, k := range dirstate.Namesakes(&a, nameMemory{v}.Having) {
					out[k] = true
				}
			}
		}
	}
	delete(out, "")
	return out
}

// traceKeys returns the keys of the accounts with traces of activity in
// the store (SPEC §32.3): an own password, 2FA, a link or a console
// password, a block, a decision about the name that is waited for, a
// link still to be used, an acknowledgement of the notice, a mark of
// activity, a request about personal data, or an entry of the log of
// actions with personal data other than the automatic collection. The
// entries of the log come separately: logged tells which keys have
// entries and which of them acted.
func (v *vaultState) traceKeys() (traces, logged map[string]bool, err error) {
	traces = map[string]bool{}
	if v.twofa != nil {
		keys, err := v.twofa.SecretKeys()
		if err != nil {
			return nil, nil, err
		}
		for k := range keys {
			traces[strings.TrimPrefix(k, adminKeyPrefix)] = true
		}
	}
	for _, b := range []string{store.BucketBlocks, store.BucketNameHeld, store.BucketLinkOnly, store.BucketNoticeAcks, store.BucketActivity} {
		keys, err := v.st.Keys(b)
		if err != nil {
			return nil, nil, err
		}
		for _, k := range keys {
			traces[k] = true
		}
	}
	for k := range v.inactive.LockedKeys() {
		traces[k] = true
	}
	if p := v.section(); p != nil {
		reqs, err := p.Requests()
		if err != nil {
			return nil, nil, err
		}
		for _, r := range reqs {
			if r.Key != "" {
				traces[r.Key] = true
			}
		}
	}
	logged, err = v.plog.Accounts()
	if err != nil {
		return nil, nil, err
	}
	for k, acted := range logged {
		if acted {
			traces[k] = true
		}
	}
	return traces, logged, nil
}

// lostRecords reads the records of lost access by key.
func (v *vaultState) lostRecords() (map[string]dirstate.LostAccount, error) {
	list, err := dirstate.ListLost(v.st)
	if err != nil {
		return nil, err
	}
	out := make(map[string]dirstate.LostAccount, len(list))
	for _, l := range list {
		out[l.Key] = l.LostAccount
	}
	return out, nil
}

// followsLoss reports whether the core follows the accounts that lost
// their access in the copies of the directory: where the personal data
// section works and people are not in an own directory.
func (v *vaultState) followsLoss() bool {
	return v.section() != nil && v.own == nil
}

// departures runs after every applied copy (followsLoss): the accounts
// that left every copy and the selection of administrators leave the
// store when they have no traces, and get a record of lost access when
// they have; an account back in a copy loses its record (SPEC §32.3). It
// waits while a copy is missing or the keys of an upstream move.
func (v *vaultState) departures() {
	if v == nil || !v.followsLoss() || v.st.Locked() {
		return
	}
	v.lookupNow(v.departed())
}

// departed is the pass of departures under lostMu; it returns the keys
// of the new records of lost access.
func (v *vaultState) departed() []string {
	v.lostMu.Lock()
	defer v.lostMu.Unlock()
	log := v.logger()
	copies, ok := v.copiesNow()
	if !ok {
		return nil
	}
	present, err := v.presentKeys(copies)
	if err != nil {
		log.Warn("accounts that left the copies not checked: the selection of administrators is not readable", "err", err)
		return nil
	}
	traces, logged, err := v.traceKeys()
	if err != nil {
		log.Warn("accounts that left the copies not checked: the store is not readable", "err", err)
		return nil
	}
	records, err := v.lostRecords()
	if err != nil {
		log.Warn("accounts that left the copies not checked: the store is not readable", "err", err)
		return nil
	}
	now, unsure := v.now().UTC(), v.unsure()
	var gone, fresh []string
	changed := false
	candidates := make(map[string]bool, len(v.seen)+len(logged))
	for k := range v.seen {
		candidates[k] = true
	}
	for k := range logged {
		candidates[k] = true
	}
	for k := range candidates {
		if present[k] || unsure[k] {
			continue
		}
		if !traces[k] {
			gone = append(gone, k)
			continue
		}
		rec, write := v.leftRecord(k, records, now)
		if !write {
			continue
		}
		if err := dirstate.SaveLost(v.st, k, rec); err != nil {
			log.Warn("record of lost access not written", "err", err)
			continue
		}
		changed = true
		if rec.State == "" {
			fresh = append(fresh, k)
		}
	}
	if v.returned(copies, records) {
		changed = true
	}
	for k := range unsure {
		if s, ok := v.seen[k]; ok && !present[k] {
			copies[k] = s // the next pass compares with it again
		}
	}
	v.seen = copies
	v.forgetGone(gone)
	if changed {
		v.lostChanged()
	}
	return fresh
}

// presentKeys returns the keys of the accounts of the copies and of the
// selection of administrators.
func (v *vaultState) presentKeys(copies map[string]seenAccount) (map[string]bool, error) {
	admins, err := v.fullSelection()
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool, len(copies)+len(admins))
	for k := range copies {
		present[k] = true
	}
	for i := range admins {
		if k := admins[i].Account.OwnKey(); k != "" {
			present[k] = true
		}
	}
	return present, nil
}

// leftRecord returns the record of lost access of an account with traces
// that left the copies; write is false when there is nothing to write.
func (v *vaultState) leftRecord(k string, records map[string]dirstate.LostAccount, now time.Time) (rec dirstate.LostAccount, write bool) {
	s, seen := v.seen[k]
	rec, ok := records[k]
	switch {
	case ok && rec.Apps:
		return rec, false
	case ok:
		rec.Apps = true
		if seen {
			rec.Profiles = s.profiles
		}
	case seen:
		// Only an account the copies had is recorded: the record names
		// it and tells where to look it up. A key of an account that
		// left before (its names unknown) follows SPEC §27.5 as before.
		rec = dirstate.LostAccount{Account: s.acct, Upstream: s.upstream, Apps: true, Profiles: s.profiles, Since: now}
		if s.acct.Refusal(now, false) == dirstate.ReasonExpired {
			// The copy it left told its end: known without a lookup.
			rec.State = dirstate.StateExpired
		}
	default:
		return rec, false
	}
	return rec, true
}

// returned clears the loss of the applications of the accounts back in a
// copy; true when a record changed.
func (v *vaultState) returned(copies map[string]seenAccount, records map[string]dirstate.LostAccount) bool {
	changed := false
	for k, rec := range records {
		if s, back := copies[k]; !back || !rec.Apps || s.acct.Shared {
			continue // or somebody else has the key now
		}
		rec.Apps, rec.Profiles = false, nil
		if err := v.putLost(k, rec); err != nil {
			v.logger().Warn("record of lost access not updated", "err", err)
			continue
		}
		changed = true
	}
	return changed
}

// forgetGone deletes the entries of the accounts without traces that
// left the copies with the same sync. The names of people of a directory stay
// for the term of a lost account (pruneNames): a directory that was taken away
// and comes back brings people the core knows (SPEC §50.3).
func (v *vaultState) forgetGone(gone []string) {
	if len(gone) == 0 {
		return
	}
	log := v.logger()
	if _, err := v.plog.ForgetCollected(gone); err != nil {
		log.Warn("records of accounts that left the copies not deleted", "err", err)
		return
	}
	if v.inactive != nil {
		for _, k := range gone {
			if err := v.inactive.Forget(k); err != nil {
				log.Warn("records of accounts that left the copies not deleted", "err", err)
				return
			}
		}
	}
	if v.own != nil {
		if err := v.logins.Forget(gone...); err != nil {
			log.Warn("records of accounts that left the copies not deleted", "err", err)
			return
		}
	}
	// The accounts left the copy with the same sync: no names.
	if p := v.section(); p != nil {
		p.ReportDeleted(privacy.DeletedAccounts, len(gone), privacy.RuleLeftSelection)
	}
	log.Info("accounts without traces left the copies and the store", "accounts", len(gone))
}

// putLost writes a record, or deletes it once it names nothing lost.
func (v *vaultState) putLost(key string, rec dirstate.LostAccount) error {
	if !rec.Apps && rec.Role == "" {
		return dirstate.DeleteLost(v.st, key)
	}
	return dirstate.SaveLost(v.st, key, rec)
}

// setAdminSource names the upstream and the role groups (role → DN) of
// the selection of administrators.
func (v *vaultState) setAdminSource(upstream string, groups []dirstate.RoleGroup) {
	m := make(map[string]string, len(groups))
	for _, g := range groups {
		m[g.Role] = g.DN
	}
	v.adminMu.Lock()
	v.adminUp, v.adminGroups = upstream, m
	v.adminMu.Unlock()
}

// roleLoss runs after a sync of the selection of administrators: an
// account that lost its role and has traces of activity gets a record of
// lost access with the role and its group; an account back in the
// selection loses the role of its record (SPEC §32.3). It runs before the
// console password of an account without a role is deleted, which is one
// of the traces.
func (v *vaultState) roleLoss(before, after []dirstate.Admin) {
	v.lookupNow(v.lostRoles(before, after))
}

// lostRoles is roleLoss under lostMu; it returns the keys of the new
// records of lost access.
func (v *vaultState) lostRoles(before, after []dirstate.Admin) []string {
	v.lostMu.Lock()
	defer v.lostMu.Unlock()
	log := v.logger()
	keep := make(map[string]bool, len(after))
	for i := range after {
		if k := after[i].Account.OwnKey(); k != "" {
			keep[k] = true
		}
	}
	traces, _, err := v.traceKeys()
	if err != nil {
		log.Warn("administrators that lost their role not checked: the store is not readable", "err", err)
		return nil
	}
	records, err := v.lostRecords()
	if err != nil {
		log.Warn("administrators that lost their role not checked: the store is not readable", "err", err)
		return nil
	}
	var fresh []string
	v.adminMu.Lock()
	up, groups := v.adminUp, v.adminGroups
	v.adminMu.Unlock()
	now := v.now().UTC()
	changed := false
	for i := range before {
		a := before[i].Account
		k := a.Key()
		if k == "" || keep[k] || !traces[k] {
			continue
		}
		rec, ok := records[k]
		if !ok {
			rec = dirstate.LostAccount{Account: a, Upstream: up, Since: now}
		}
		role := before[i].Had()
		if rec.Role == role {
			continue
		}
		rec.Role, rec.Group = role, groups[role]
		if err := dirstate.SaveLost(v.st, k, rec); err != nil {
			log.Warn("record of lost access not written", "err", err)
			continue
		}
		changed = true
		if rec.State == "" {
			fresh = append(fresh, k)
		}
	}
	for k, rec := range records {
		if rec.Role == "" || !keep[k] {
			continue
		}
		rec.Role, rec.Group = "", ""
		if err := v.putLost(k, rec); err != nil {
			log.Warn("record of lost access not updated", "err", err)
			continue
		}
		changed = true
	}
	if changed {
		v.lostChanged()
	}
	return fresh
}

// lookupFunc looks up the state of one account in an upstream
// (dirstate.AdminSource.State).
type lookupFunc func(ctx context.Context, upstream string, a dirstate.Account) (dirstate.Account, string, error)

// errNoSource: the upstream of a record is not configured, or its keys
// move.
var errNoSource = errors.New("the upstream of the account cannot be read now")

// lookupNow looks up at once the accounts that just lost access, so that
// a bind refused right after the sync tells why; the loop looks up the
// rest and later changes.
func (v *vaultState) lookupNow(keys []string) {
	fn := v.lookup.Load()
	if fn == nil || len(keys) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(v.ctx, lostLookupTimeout)
	defer cancel()
	now := v.now().UTC()
	changed := false
	for i, k := range keys {
		if i >= lostBatch || ctx.Err() != nil {
			break
		}
		rec, ok, err := dirstate.LoadLost(v.st, k)
		if err != nil || !ok {
			continue
		}
		acct, state, err := (*fn)(ctx, rec.Upstream, rec.Account)
		if err != nil {
			continue
		}
		changed = v.setLostState(k, acct, state, now) || changed
	}
	if changed {
		v.rebuildLost()
	}
}

// lookupState is the lookupFunc of a generation.
func (d *daemon) lookupState(ctx context.Context, upstream string, a dirstate.Account) (dirstate.Account, string, error) {
	src, ok := d.directorySource(upstream)
	if !ok {
		return dirstate.Account{}, "", errNoSource
	}
	return src.State(ctx, a)
}

// lostChanged rebuilds the index of lost accounts and wakes the point
// lookups.
func (v *vaultState) lostChanged() {
	v.rebuildLost()
	select {
	case v.lostKick <- struct{}{}:
	default:
	}
}

// rebuildLost reads the index of the lost accounts the profiles refuse
// with a reason: those that left the copies, disabled in the directory or
// past their end.
func (v *vaultState) rebuildLost() {
	if v.st.Locked() {
		return
	}
	list, err := dirstate.ListLost(v.st)
	if err != nil {
		v.logger().Warn("records of lost access not read", "err", err)
		return
	}
	idx := &lostIndex{m: map[string]string{}}
	for _, l := range list {
		var r string
		switch l.State {
		case dirstate.StateDisabled:
			r = dirstate.ReasonDisabled
		case dirstate.StateExpired:
			r = dirstate.ReasonExpired
		}
		if r == "" || !l.Apps {
			continue
		}
		a := l.Account
		idx.m["k:"+l.Key] = r
		for _, n := range []string{a.SAM, a.UPN, a.Name()} {
			if n != "" {
				idx.m["n:"+strings.ToLower(n)] = r
			}
		}
		if a.DN != "" {
			if p, err := ldapfilter.ParseDN(a.DN); err == nil {
				idx.m["d:"+strings.ToLower(p.Canonical())] = r
			}
		}
	}
	v.lost.Store(idx)
}

// lostReason is vdir.AccessOptions.Lost: why an account outside the copy
// that the core keeps with traces cannot bind (SPEC §32.3).
func (v *vaultState) lostReason(key, name string) string {
	idx := v.lost.Load()
	if idx == nil {
		return ""
	}
	if key != "" {
		if r := idx.m["k:"+key]; r != "" {
			return r
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if r := idx.m["n:"+strings.ToLower(name)]; r != "" {
		return r
	}
	if i := strings.LastIndex(name, `\`); i >= 0 {
		if r := idx.m["n:"+strings.ToLower(name[i+1:])]; r != "" {
			return r
		}
	}
	if strings.Contains(name, "=") {
		if p, err := ldapfilter.ParseDN(name); err == nil {
			return idx.m["d:"+strings.ToLower(p.Canonical())]
		}
	}
	return ""
}

// graceDays is the term after which a record of a lost role alone
// leaves: privacy.grace_days, its default without the section.
func (v *vaultState) graceDays() int {
	if p := v.section(); p != nil {
		if g, _, err := p.DeletionTerms(); err == nil && g > 0 {
			return g
		}
	}
	return config.DefaultPrivacy().GraceDays
}

// forgetLost deletes the record of lost access, the mark of activity and
// the former logins of an anonymised account. With refused, its block or its
// wait for a decision stays until the entry is gone, and so does what the
// directory is asked about it by. What an administrator decided about it stays
// as long as the account it was compared with has records.
func (v *vaultState) forgetLost(key string, refused bool) error {
	v.lostMu.Lock()
	err := dirstate.DeleteLost(v.st, key)
	v.lostMu.Unlock()
	if err != nil {
		return err
	}
	if v.activity != nil {
		if err := v.activity.Forget(key); err != nil {
			return err
		}
	}
	if v.inactive != nil {
		if err := v.inactive.Forget(key); err != nil {
			return err
		}
	}
	if err := v.logins.Strip(key, refused, nameMemory{v}.Recorded); err != nil {
		return err
	}
	v.rebuildLost()
	return nil
}

// directorySource returns the reader of one upstream for the selection of
// administrators and the point lookups; ok is false when the upstream is
// not configured or its disabled_filter does not parse (aldap check
// refuses such a filter).
func (d *daemon) directorySource(name string) (dirstate.AdminSource, bool) {
	up, ucfg := d.upstreams[name], d.cfg.Upstreams[name]
	if up == nil || ucfg == nil {
		return dirstate.AdminSource{}, false
	}
	src := dirstate.AdminSource{Up: up, Kind: ucfg.Kind, BaseDN: ucfg.BaseDN, RespectLockout: d.cfg.Directory.RespectLockout}
	if v := d.state.vault; v != nil {
		src.Now = v.now
	}
	if ucfg.Kind == "generic" && ucfg.DisabledFilter != "" {
		f, err := ldapfilter.Parse(ucfg.DisabledFilter)
		if err != nil {
			return dirstate.AdminSource{}, false
		}
		src.Disabled = f
	}
	return src, true
}

// lostLoop looks up the state of the lost accounts in the directory: at
// once, every lostLookupInterval and when a pass records new ones. Each
// account is looked up again after lostRecheck; a record of a lost role
// alone leaves after privacy.grace_days.
func (d *daemon) lostLoop(ctx context.Context) {
	v := d.state.vault
	for {
		d.lookupLost(ctx)
		t := time.NewTimer(lostLookupInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-v.lostKick:
			t.Stop()
		}
	}
}

// lookupLost is one turn of lostLoop.
func (d *daemon) lookupLost(ctx context.Context) {
	v := d.state.vault
	if v.st.Locked() {
		return
	}
	log := v.logger()
	list, err := dirstate.ListLost(v.st)
	if err != nil {
		log.Warn("records of lost access not read", "err", err)
		return
	}
	now := v.now().UTC()
	grace := time.Duration(v.graceDays()) * 24 * time.Hour
	n, changed := 0, false
	for _, l := range list {
		if ctx.Err() != nil {
			return
		}
		if !l.Apps && now.Sub(l.Since) >= grace {
			v.lostMu.Lock()
			err := dirstate.DeleteLost(v.st, l.Key)
			v.lostMu.Unlock()
			if err != nil {
				log.Warn("record of a lost role not deleted", "err", err)
			}
			changed = true
			continue
		}
		if (!l.Checked.IsZero() && now.Sub(l.Checked) < lostRecheck) || n >= lostBatch {
			continue
		}
		n++
		acct, state, err := d.lookupState(ctx, l.Upstream, l.Account)
		if err != nil {
			// No answer: the next turn asks again.
			log.Debug("state of a lost account not looked up", "upstream", l.Upstream, "err", err)
			continue
		}
		if v.setLostState(l.Key, acct, state, now) {
			changed = true
		}
	}
	if changed {
		v.rebuildLost()
	}
}

// setLostState writes the state a point lookup told; false when the
// record is gone meanwhile.
func (v *vaultState) setLostState(key string, acct dirstate.Account, state string, now time.Time) bool {
	v.lostMu.Lock()
	defer v.lostMu.Unlock()
	rec, ok, err := dirstate.LoadLost(v.st, key)
	if err != nil || !ok {
		return false
	}
	rec.State, rec.Checked = state, now
	if state != dirstate.StateGone && acct.Key() == key {
		rec.Account = acct
	}
	if err := dirstate.SaveLost(v.st, key, rec); err != nil {
		v.logger().Warn("record of lost access not updated", "err", err)
		return false
	}
	return true
}

// lostAccess is the access state of a lost account for the API.
func lostAccess(state string) string {
	switch state {
	case dirstate.StateDisabled:
		return api.AccessDisabled
	case dirstate.StateExpired:
		return api.AccessExpired
	case dirstate.StateGone:
		return api.AccessGone
	}
	return api.AccessLeft
}

// LostAdmins implements webapi.Panel and api.AdminLister: the accounts
// whose loss of a role waits for a confirmation (SPEC §50.2, rule 8), then those
// that lost it with traces of activity, the latest first (SPEC §32.3).
func (c *controller) LostAdmins() ([]api.LostAdmin, error) {
	if !c.AdminsEnabled() {
		return []api.LostAdmin{}, nil
	}
	_, v, err := c.adminStore()
	if err != nil {
		return nil, err
	}
	list, err := dirstate.ListLost(v.st)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	due := v.deletionDates()
	grace := time.Duration(v.graceDays()) * 24 * time.Hour
	out := []api.LostAdmin{}
	admins, err := v.fullSelection()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	v.adminMu.Lock()
	groups := v.adminGroups
	v.adminMu.Unlock()
	for _, a := range waitingAdmins(admins) {
		out = append(out, api.LostAdmin{Account: cmp.Or(a.Account.Name(), a.Account.OwnKey()), Key: a.Account.OwnKey(), Role: a.Was, Group: groups[a.Was], Since: a.Since.UTC(), Waiting: true})
	}
	for _, l := range list {
		if l.Role == "" {
			continue
		}
		la := api.LostAdmin{Account: l.Account.Name(), Key: l.Key, Role: l.Role, Group: l.Group, State: l.State, Since: l.Since.UTC()}
		if la.Account == "" {
			la.Account = l.Key
		}
		if !l.Checked.IsZero() {
			t := l.Checked.UTC()
			la.Checked = &t
		}
		switch t, ok := due[l.Key]; {
		case ok:
			la.Deletes = &t
		case !l.Apps:
			// The record of the role alone leaves after grace_days.
			t := l.Since.Add(grace).UTC()
			la.Deletes = &t
		}
		out = append(out, la)
	}
	return out, nil
}

// ConfirmLost implements webapi.Panel and api.AdminLister.
func (c *controller) ConfirmLost(ctx context.Context, keys []string, by string) ([]string, error) {
	if !c.AdminsEnabled() {
		return nil, api.ErrLossKnown
	}
	d, v, err := c.adminStore()
	if err != nil {
		return nil, err
	}
	lost, err := v.confirmLoss(keys)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	if len(lost) == 0 {
		return nil, api.ErrLossKnown
	}
	names := make([]string, len(lost))
	for i := range lost {
		a := &lost[i].Account
		names[i] = cmp.Or(a.Name(), a.OwnKey())
		d.recordData(ctx, a.OwnKey(), privacy.LogEntry{Action: privacy.ActChange, What: []string{whatRole}})
		v.logger().Info("loss of a role of the admin panel confirmed", "account", names[i], "role", lost[i].Was, "by", by)
	}
	return names, nil
}

// deletionDates returns when the planned deletion runs its next step for
// each account it plans (none without the personal data section).
func (v *vaultState) deletionDates() map[string]time.Time {
	out := map[string]time.Time{}
	p := v.section()
	if p == nil {
		return out
	}
	view, err := p.Planned()
	if err != nil {
		return out
	}
	for _, it := range view.Items {
		if t, ok := out[it.ID]; !ok || it.At.Before(t) {
			out[it.ID] = it.At.UTC()
		}
	}
	return out
}
