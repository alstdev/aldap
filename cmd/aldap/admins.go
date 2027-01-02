package main

import (
	"context"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// Intervals of the administrator selection sync (SPEC §17.1): the default
// cache.sync_interval, and the pause after a failed read.
const (
	adminSyncInterval = 5 * time.Minute
	adminRetry        = 30 * time.Second
)

// adminLoop keeps the administrator selection of [web.admin] in the store
// while this generation runs: at once, then every adminSyncInterval, and
// right after the store is unlocked. Without role groups the stored
// selection is emptied once, so removed groups grant nothing.
func (d *daemon) adminLoop(ctx context.Context) {
	v := d.state.vault
	a := d.cfg.Web.Admin
	groups := a.Groups()
	if len(groups) == 0 {
		v.clearAdmins(ctx)
		return
	}
	rg := make([]dirstate.RoleGroup, len(groups))
	for i, g := range groups {
		rg[i] = dirstate.RoleGroup{Role: g.Role, DN: g.DN}
	}
	if v.own != nil {
		d.ownAdminLoop(ctx, rg)
		return
	}
	name := a.UpstreamName(d.cfg)
	up, ucfg := d.upstreams[name], d.cfg.Upstreams[name]
	if up == nil || ucfg == nil {
		d.log.Error("administrator selection: upstream not found", "upstream", name)
		return
	}
	src, ok := d.directorySource(name)
	if !ok {
		// aldap check refuses such a filter: never read the selection
		// without the state it names.
		d.log.Error("administrator selection: disabled_filter does not parse", "upstream", name)
		return
	}
	src.IncludeDisabled = a.IncludeDisabled
	v.setAdminSource(name, rg)
	for {
		wait := adminSyncInterval
		if !v.syncAdmins(ctx, src, rg) {
			wait = adminRetry
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-v.adminKick:
			t.Stop()
		}
	}
}

// syncAdmins reads the selection and stores it; false when it should be
// retried soon. A locked store waits for the unlock (adminKick).
func (v *vaultState) syncAdmins(ctx context.Context, src dirstate.AdminSource, groups []dirstate.RoleGroup) bool {
	if v.st.Locked() {
		return true
	}
	log := v.logger()
	read, err := src.Members(ctx, groups)
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("administrator selection not read: the stored one stays", "err", err)
		}
		return false
	}
	n, ok := v.follow(read, groups)
	if !ok {
		return false
	}
	v.departures()
	log.Info("administrator selection synced", "accounts", n)
	return true
}

// follow puts the selection that follows a reading of the role groups in
// place of the present one, with what goes with a lost role (SPEC §50.2, rule
// 8); it returns the accounts that were read.
func (v *vaultState) follow(read dirstate.Reading, groups []dirstate.RoleGroup) (int, bool) {
	v.selMu.Lock()
	defer v.selMu.Unlock()
	log := v.logger()
	before, err := v.fullSelection()
	switch {
	case err == nil:
	case len(read.Unclear)+len(read.Empty) > 0:
		// Nobody can say who had a role that a doubtful group does not show.
		log.Warn("administrator groups not read in full, and the stored selection is not readable: it stays", "err", err)
		return 0, false
	default:
		// The events of removed console passwords name the keys then.
		log.Debug("administrator selection before the sync not read", "err", err)
	}
	admins, unclear := read.After(before, groups, v.now().UTC())
	if admins, err = v.places.publishAdmins(admins, v.saveSelection); err != nil {
		log.Warn("administrator selection not written", "err", err)
		return 0, false
	}
	if v.setUnclear(unclear) {
		log.Warn("administrator groups not read in full: a group is missing, is empty or has a member without an identifier; the roles it does not show are taken, "+
			"and the admin panel passwords and links of these accounts stay until an administrator confirms the loss", "groups", v.unclearGroups())
	}
	// The record of a lost role reads the console password first.
	v.roleLoss(before, admins)
	v.dropConsole(before, admins)
	return len(read.Admins), true
}

// setUnclear notes the role groups the last reading did not show in full;
// true when there are some and they are others than before.
func (v *vaultState) setUnclear(groups []dirstate.RoleGroup) bool {
	v.adminMu.Lock()
	defer v.adminMu.Unlock()
	fresh := len(groups) > 0 && !slices.Equal(groups, v.adminUnclear)
	v.adminUnclear = groups
	return fresh
}

// unclearGroups are the DNs of these groups.
func (v *vaultState) unclearGroups() []string {
	v.adminMu.Lock()
	defer v.adminMu.Unlock()
	out := make([]string, 0, len(v.adminUnclear))
	for _, g := range v.adminUnclear {
		out = append(out, g.DN)
	}
	return out
}

// confirmLoss ends the wait of the accounts with the keys whose loss of a role
// is not confirmed: they lose what goes with the role, as after a complete
// reading. It returns them as they waited; an account that does not wait is left
// out.
func (v *vaultState) confirmLoss(keys []string) ([]dirstate.Admin, error) {
	var done []dirstate.Admin
	err := func() error {
		v.selMu.Lock()
		defer v.selMu.Unlock()
		before, err := v.fullSelection()
		if err != nil {
			return err
		}
		after := make([]dirstate.Admin, 0, len(before))
		for _, a := range before {
			if a.Was != "" && slices.Contains(keys, a.Account.OwnKey()) {
				done = append(done, a)
				if a.Role == "" {
					continue
				}
				a.Was, a.Since = "", time.Time{}
			}
			after = append(after, a)
		}
		if len(done) == 0 {
			return nil
		}
		if after, err = v.places.publishAdmins(after, v.saveSelection); err != nil {
			return err
		}
		v.roleLoss(before, after)
		v.dropConsole(before, after)
		return nil
	}()
	if err != nil {
		return nil, err
	}
	if len(done) > 0 {
		v.departures()
	}
	return done, nil
}

// waitingAdmins are the accounts of the selection whose loss of a role is not
// confirmed.
func waitingAdmins(admins []dirstate.Admin) []dirstate.Admin {
	return slices.DeleteFunc(slices.Clone(admins), func(a dirstate.Admin) bool { return a.Was == "" })
}

// selectionAlerts tell of accounts that lost a role by a reading of the groups
// that was not complete.
func (v *vaultState) selectionAlerts() []api.Alert {
	if v.st.Locked() {
		return nil
	}
	admins, err := v.fullSelection()
	wait := waitingAdmins(admins)
	if err != nil || len(wait) == 0 {
		return nil
	}
	groups := v.unclearGroups()
	a := api.Alert{Reason: api.RecordsAdmins, Accounts: len(wait), Since: wait[0].Since}
	v.adminMu.Lock()
	for _, w := range wait {
		if g := v.adminGroups[w.Was]; len(v.adminUnclear) == 0 && g != "" && !slices.Contains(groups, g) {
			groups = append(groups, g) // not read since the start
		}
		if w.Since.Before(a.Since) {
			a.Since = w.Since
		}
	}
	v.adminMu.Unlock()
	a.Object = strings.Join(groups, "; ")
	return []api.Alert{a}
}

// clearAdmins empties the stored selection when no role group is
// configured (store unlocked; otherwise after the unlock).
func (v *vaultState) clearAdmins(ctx context.Context) {
	for {
		if !v.st.Locked() {
			if keys, err := v.st.Keys(store.BucketAdmins); err == nil && len(keys) > 0 {
				before, err := v.fullSelection()
				if err != nil {
					v.logger().Debug("administrator selection before the clearing not read", "err", err)
				}
				if _, err := v.places.publishAdmins(nil, v.saveSelection); err != nil {
					v.logger().Warn("administrator selection not cleared", "err", err)
				} else {
					v.logger().Info("administrator selection cleared: [web.admin] has no role group")
					v.dropConsole(before, nil)
				}
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-v.adminKick:
		}
	}
}

// dropConsole removes the console passwords and console links of the
// accounts that are not in the selection now (SPEC §32.2): a role given
// again later needs a new console link. An account whose loss of the role is
// not confirmed is in it still. before names the accounts of the
// selection that the sync replaced.
func (v *vaultState) dropConsole(before, now []dirstate.Admin) {
	v.dropDrafts(now)
	if v.twofa == nil {
		return
	}
	keep := make(map[string]bool, len(now))
	for i := range now {
		if k := now[i].Account.OwnKey(); k != "" {
			keep[k] = true
		}
	}
	names := make(map[string]string, len(before))
	for i := range before {
		names[before[i].Account.OwnKey()] = before[i].Account.Name()
	}
	n, err := v.twofa.DropConsole(func(key string) bool { return keep[key] }, func(key string) string {
		if name := names[key]; name != "" {
			return name
		}
		return key
	})
	if err != nil {
		v.logger().Warn("admin panel passwords of accounts without a role not removed", "err", err)
		return
	}
	if n > 0 {
		v.logger().Info("admin panel passwords of accounts without a role removed", "accounts", n)
	}
}

// dropDrafts removes the drafts of the console of the accounts without
// the role admin now (SPEC §33.6): only that role changes the
// configuration. The draft of the emergency administrator stays.
func (v *vaultState) dropDrafts(now []dirstate.Admin) {
	if v.cfgs == nil {
		return
	}
	admins, all := make(map[string]bool, len(now)), make(map[string]bool, len(now))
	for i := range now {
		all[now[i].Account.OwnKey()] = true
		if now[i].Had() == config.RoleAdmin {
			admins[now[i].Account.OwnKey()] = true
		}
	}
	if err := v.cfgs.DropSeen(func(account string) bool { return account == webapi.KindEmergency || all[account] }); err != nil {
		v.logger().Warn("closed explanations of the admin panel of accounts without a role not removed", "err", err)
	}
	gone, err := v.cfgs.DropDrafts(func(account string) bool { return account == webapi.KindEmergency || admins[account] })
	if err != nil {
		v.logger().Warn("drafts of the admin panel of accounts without the role admin not removed", "err", err)
		return
	}
	if len(gone) > 0 {
		v.logger().Info("drafts of the admin panel of accounts without the role admin removed", "accounts", len(gone))
	}
}

// saveSelection stores the selection and replaces the cached one.
func (v *vaultState) saveSelection(admins []dirstate.Admin) error {
	if err := dirstate.SaveAdmins(v.st, admins); err != nil {
		return err
	}
	v.setSelection(admins)
	return nil
}

// setSelection replaces the cached selection after a sync.
func (v *vaultState) setSelection(admins []dirstate.Admin) {
	v.adminMu.Lock()
	v.admins, v.adminsLoaded = admins, true
	v.adminMu.Unlock()
}

// selection returns the administrators: the accounts of fullSelection with a
// role and a record key of their own. One that shares its key with a person of
// another directory, or with another member, has no role until the key is its
// own (SPEC §50.2).
func (v *vaultState) selection() ([]dirstate.Admin, error) {
	admins, err := v.fullSelection()
	return without(admins, func(a dirstate.Admin) bool { return a.Account.Shared || a.Role == "" }), err
}

// guarded returns the accounts that the limits of a person with a role apply
// to: those of selection, and those that lost a role by a reading of the groups
// that was not complete (SPEC §50.2, rule 8). Their role is Admin.Had.
func (v *vaultState) guarded() ([]dirstate.Admin, error) {
	admins, err := v.fullSelection()
	return without(admins, func(a dirstate.Admin) bool { return a.Account.Shared }), err
}

// without returns admins but for those out takes, the same slice when it takes
// nobody.
func without(admins []dirstate.Admin, out func(dirstate.Admin) bool) []dirstate.Admin {
	if slices.ContainsFunc(admins, out) {
		return slices.DeleteFunc(slices.Clone(admins), out)
	}
	return admins
}

// fullSelection returns the administrator selection: the one of the last
// sync, or the stored one until the first sync of this process ends. The
// slice is shared: it is read, never changed.
func (v *vaultState) fullSelection() ([]dirstate.Admin, error) {
	v.adminMu.Lock()
	defer v.adminMu.Unlock()
	if v.adminsLoaded {
		return v.admins, nil
	}
	admins, err := dirstate.LoadAdmins(v.st)
	if err != nil {
		return nil, err
	}
	v.admins, v.adminsLoaded = admins, true
	return admins, nil
}
