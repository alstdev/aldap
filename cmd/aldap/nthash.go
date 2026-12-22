package main

import (
	"context"
	"errors"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/privacy"
)

// ntRole names the group of [vault.nt_hash] in a member read; it grants
// no role.
const ntRole = "nt_hash"

// errNTNotReady is a member read before the own directory is loaded or
// while the record keys move: read again later.
var errNTNotReady = errors.New("not ready")

// ntReader reads the account keys of the members of the group.
type ntReader func(ctx context.Context) (map[string]struct{}, error)

// ntLoop keeps the members of the group of [vault.nt_hash] for the own
// passwords while this generation runs (SPEC §26.5): at once, then every
// adminSyncInterval, after an unlock and after a change of the own
// directory. A password set, changed or kept for a member gets an NT
// hash; an account that left the group loses it at the next read. Off,
// every NT hash is removed once the store is unlocked.
func (d *daemon) ntLoop(ctx context.Context) {
	v := d.state.vault
	if v.pw == nil {
		return
	}
	n := d.cfg.Vault.NTHash
	group := ""
	if n.Enabled {
		group = n.Group
	}
	if v.pw.NTGroup() != group {
		// Another group, or off: the members read before do not apply.
		v.pw.SetNT(group, nil)
	}
	read, ok := d.ntReader(group)
	if !ok {
		return
	}
	for {
		wait, done := v.syncNT(ctx, group, read)
		if done {
			return
		}
		var t *time.Timer
		var tick <-chan time.Time
		if wait > 0 {
			t = time.NewTimer(wait)
			tick = t.C
		}
		select {
		case <-ctx.Done():
		case <-tick:
		case <-v.ntKick:
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// ntReader returns the member read of the group: nil while it is off;
// false when the upstream of the group is missing.
func (d *daemon) ntReader(group string) (ntReader, bool) {
	v := d.state.vault
	switch {
	case group == "":
		return nil, true
	case v.own != nil:
		return func(context.Context) (map[string]struct{}, error) {
			if v.st.Locked() || !v.dir.Loaded() {
				return nil, errNTNotReady
			}
			return ntMembers(v.ownIndex().admins([]dirstate.RoleGroup{{Role: ntRole, DN: group}})), nil
		}, true
	}
	name := d.cfg.Vault.NTHash.UpstreamName(d.cfg)
	up, ucfg := d.upstreams[name], d.cfg.Upstreams[name]
	if up == nil || ucfg == nil {
		d.log.Error("NT hashes: upstream not found", "upstream", name)
		return nil, false
	}
	return func(ctx context.Context) (map[string]struct{}, error) {
		// Members read under the new keys while the records still move
		// would remove the NT hashes kept under the old ones.
		if v.keys.moving(name) {
			return nil, errNTNotReady
		}
		src := dirstate.AdminSource{Up: up, Kind: ucfg.Kind, BaseDN: ucfg.BaseDN, RespectLockout: d.cfg.Directory.RespectLockout}
		if ucfg.Kind == "generic" {
			src.Keys = v.keys.scheme(name)
		}
		members, err := src.Members(ctx, []dirstate.RoleGroup{{Role: ntRole, DN: group}})
		if err != nil {
			return nil, err
		}
		return ntMembers(members), nil
	}, true
}

// ntMembers returns the account keys of a member read.
func ntMembers(members []dirstate.Admin) map[string]struct{} {
	out := make(map[string]struct{}, len(members))
	for i := range members {
		if key := members[i].Account.Key(); key != "" {
			out[key] = struct{}{}
		}
	}
	return out
}

// syncNT reads the members (read nil: off) and removes the NT hashes
// outside the group. It returns when to read again (0: at the next kick)
// and whether nothing is left to do.
func (v *vaultState) syncNT(ctx context.Context, group string, read ntReader) (time.Duration, bool) {
	if v.st.Locked() {
		return 0, false
	}
	log := v.logger()
	if read != nil {
		members, err := read(ctx)
		switch {
		case errors.Is(err, errNTNotReady):
			return adminRetry, false
		case err != nil:
			if ctx.Err() == nil {
				log.Warn("NT hash group not read: the members read before stay", "err", err)
			}
			return adminRetry, false
		}
		v.pw.SetNT(group, members)
	}
	removed, err := v.pw.PruneNT()
	if err != nil {
		log.Warn("NT hashes not removed", "err", err)
		return adminRetry, false
	}
	if removed > 0 {
		log.Info("NT hashes removed", "accounts", removed, "off", read == nil)
		if p := v.section(); p != nil {
			p.ReportDeleted(privacy.DeletedNTHash, removed, privacy.RuleNTHash)
		}
		v.compact()
	}
	if read == nil {
		return 0, true
	}
	return adminSyncInterval, false
}

// kickNT wakes the NT hash loop: after an unlock, a change of the own
// directory or a move of the record keys.
func (v *vaultState) kickNT() {
	select {
	case v.ntKick <- struct{}{}:
	default:
	}
}
