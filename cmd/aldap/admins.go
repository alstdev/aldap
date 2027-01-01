package main

import (
	"context"
	"slices"
	"time"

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
		if ucfg.Kind == "generic" {
			src.Keys = v.keys.scheme(name)
		}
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
	admins, err := src.Members(ctx, groups)
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("administrator selection not read: the stored one stays", "err", err)
		}
		return false
	}
	before, err := v.fullSelection()
	if err != nil {
		// The events of removed console passwords name the keys then.
		log.Debug("administrator selection before the sync not read", "err", err)
	}
	if admins, err = v.shared.publishAdmins(admins, v.saveSelection); err != nil {
		log.Warn("administrator selection not written", "err", err)
		return false
	}
	if !src.Keys.Moving && (!src.Keys.Respelling() || !respelledAdmins(before) && !respelledAdmins(admins)) {
		// While the records move to new keys a record under a former key
		// is not a lost role: the drop waits for the next sync. The
		// record of a lost role reads the console password first.
		v.roleLoss(before, admins)
		v.dropConsole(before, admins)
		v.departures()
	}
	v.adminMu.Lock()
	v.adminKeys, v.adminKeysRead = src.Keys, true
	v.adminMu.Unlock()
	v.keys.kick() // a selection read with the scheme may complete a move
	log.Info("administrator selection synced", "accounts", len(admins))
	return true
}

// respelledAdmins reports whether a former version gave the DN of one of
// the administrators another record key.
func respelledAdmins(admins []dirstate.Admin) bool {
	return slices.ContainsFunc(admins, func(a dirstate.Admin) bool { return respelledAccount(&a.Account) })
}

// selectionKeys returns the selection read in this process and the key
// scheme it was read with; ok is false before the first read.
func (v *vaultState) selectionKeys() (admins []dirstate.Admin, keys dirstate.KeyScheme, ok bool) {
	v.adminMu.Lock()
	defer v.adminMu.Unlock()
	return v.admins, v.adminKeys, v.adminKeysRead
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
				if _, err := v.shared.publishAdmins(nil, v.saveSelection); err != nil {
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
// accounts without a role in the selection now (SPEC §32.2): a role given
// again later needs a new console link. before names the accounts of the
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
		if now[i].Role == config.RoleAdmin {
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

// selection returns the administrators: the accounts of fullSelection with
// a record key of their own. One that shares its key with a person of
// another directory has no role until the key is its own (SPEC §16.1).
func (v *vaultState) selection() ([]dirstate.Admin, error) {
	admins, err := v.fullSelection()
	if shares := func(a dirstate.Admin) bool { return a.Account.Shared }; slices.ContainsFunc(admins, shares) {
		admins = slices.DeleteFunc(slices.Clone(admins), shares)
	}
	return admins, err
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
