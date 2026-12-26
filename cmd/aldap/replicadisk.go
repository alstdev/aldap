package main

import (
	"errors"
	"sync"
	"sync/atomic"

	"aldap/internal/cache"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/vdir"
)

// replicaDisk keeps the copy of one replica profile in replica.db
// (server.mode = vault, SPEC §17.1): every applied copy is written, and a
// replica without a copy takes the one on disk at start or once the
// store is unlocked. A copy applied before the one on disk was read is
// compared with it by the guard before it replaces it. It lives as long
// as its profileCache.
//
// In server.mode = proxy the copy stays in memory: only the accounts that
// appear in it and leave it are followed (SPEC §35.5), of a profile that
// checks a 2FA code; another one only tells the keys of its accounts.
type replicaDisk struct {
	v       *vaultState
	profile string
	// memory: nothing is written to replica.db (server.mode = proxy).
	// keysOnly: nor is anybody followed.
	memory, keysOnly bool
	// upstream names the directory the copy is read from.
	upstream string
	fp       string
	rep      *cache.Replica
	// dir encodes and decodes the copy: the Directory of the newest
	// generation built for this profile configuration.
	dir atomic.Pointer[vdir.Directory]

	mu      sync.Mutex
	pending *cache.Snapshot // applied before the copy on disk was read
	read    bool            // load read the copy on disk or found none usable
}

// save is cache.ReplicaOptions.OnApply. A copy applied before the copy on
// disk was read waits for load; a copy that load held for review against
// the copy from disk is not written.
func (p *replicaDisk) save(s *cache.Snapshot) {
	defer p.v.keys.kick() // a copy read with the scheme may complete a move
	if p.keysOnly {
		return
	}
	if p.memory {
		p.follow(s.Data)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.read {
		p.pending = s
		return
	}
	if cur := p.rep.Snapshot(); cur != nil && cur.Source == cache.SourceDisk {
		return
	}
	p.write(s)
}

// write encodes a copy and stores it; a failure leaves the previous copy
// on disk and is logged (the copy in memory keeps serving).
func (p *replicaDisk) write(s *cache.Snapshot) {
	d := p.dir.Load()
	if d == nil {
		return
	}
	log := p.v.logger()
	data, err := d.EncodeReplica(s.Data)
	if err == nil {
		err = dirstate.SaveReplica(p.v.st, p.profile, dirstate.ReplicaRecord{Fingerprint: p.fp, At: s.At, Entries: s.Entries, Data: data})
	}
	if err != nil {
		log.Warn("directory copy not written to the store", "profile", p.profile, "err", err)
		return
	}
	log.Debug("directory copy written to the store", "profile", p.profile, "entries", s.Entries)
	p.follow(s.Data)
}

// follow records the accounts that appear in the copy and those that left
// every copy (SPEC §27.6, §32.3). While the records move to new keys every
// account would look new: the next sync tells the new ones.
func (p *replicaDisk) follow(data any) {
	if p.v.keys.moving(p.upstream) {
		return
	}
	accts := vdir.ReplicaAccounts(data)
	p.v.collectCopy(accts)
	p.v.noteLogins(accts)
	p.v.departures()
}

// load reads the copy on disk once the store is unlocked: a replica
// without a copy takes it; a copy applied before (the store was locked at
// start) was compared with no copy, so the guard compares it with the one
// on disk first (cache.Replica.Recheck), and it is written unless held.
func (p *replicaDisk) load() {
	if p.v.st.Locked() {
		return
	}
	if p.memory {
		// A copy synced while the store was locked is followed now.
		if data, _, ok := p.rep.Current(); ok {
			p.follow(data)
		}
		return
	}
	d := p.dir.Load()
	if d == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.read {
		return
	}
	p.read = true
	pending := p.pending
	p.pending = nil
	disk := p.readDisk(d)
	if disk != nil {
		// The accounts of the copy on disk are the ones a newer copy
		// is compared with (SPEC §32.3).
		p.v.seenAccounts(p.upstream, p.profile, disk.Data)
	}
	if disk != nil && (p.rep.Restore(*disk) || p.rep.Recheck(*disk)) {
		return
	}
	if pending != nil {
		p.write(pending)
	}
}

// recall takes from the copy on disk, whatever configuration it was made
// for, the keys its accounts had, before a new copy replaces it: while the
// records move, an entry may not tell its former key any more (SPEC §16.1).
func (p *replicaDisk) recall() {
	if p.memory || p.keysOnly || p.v.st.Locked() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, err := dirstate.LastReplica(p.v.st, p.profile)
	if errors.Is(err, dirstate.ErrNoCopy) {
		return
	}
	var accts []dirstate.Account
	var keys dirstate.KeyScheme
	if err == nil {
		accts, keys, err = vdir.LastAccounts(rec.Data)
	}
	if err != nil {
		p.v.logger().Warn("directory copy on disk not read: locks for inactivity may stay under former keys", "profile", p.profile, "err", err)
		return
	}
	p.v.keys.remember(p.upstream, keys, accts)
}

// wasRead reports whether load looked for the copy on disk; a copy that is
// only in memory has none.
func (p *replicaDisk) wasRead() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.read || p.memory || p.keysOnly
}

// readDisk decodes the copy on disk (nil: none for this configuration, or
// not readable).
func (p *replicaDisk) readDisk(d *vdir.Directory) *cache.Snapshot {
	log := p.v.logger()
	rec, err := dirstate.LoadReplica(p.v.st, p.profile, p.fp)
	switch {
	case errors.Is(err, dirstate.ErrNoCopy):
		log.Info("no directory copy on disk for this profile configuration", "profile", p.profile)
		return nil
	case err != nil:
		log.Warn("directory copy on disk not read", "profile", p.profile, "err", err)
		return nil
	}
	data, n, err := d.DecodeReplica(rec.Data)
	if err != nil {
		log.Warn("directory copy on disk not read", "profile", p.profile, "err", err)
		return nil
	}
	return &cache.Snapshot{Data: data, Entries: n, At: rec.At}
}

// guard is cache.ReplicaOptions.Guard: the [directory] settings in force.
func (v *vaultState) guard(cur, next any) (dirstate.Diff, bool) {
	g := v.guardCfg.Load()
	if g == nil {
		return vdir.GuardDiff(cur, next, v.now(), false), false
	}
	d := vdir.GuardDiff(cur, next, v.now(), g.RespectLockout)
	return d, g.Holds(d)
}

// expiry is cache.ReplicaOptions.Expiry: the end dates a copy sets or
// moves earlier, against the [directory] thresholds in force (SPEC §17.3).
func (v *vaultState) expiry(cur, next any) (dirstate.ExpiryDiff, bool) {
	d := vdir.ExpiryDiff(cur, next)
	g := v.guardCfg.Load()
	if g == nil {
		return d, false
	}
	return d, g.Warns(d)
}

// setDirectory takes the [directory] settings of a started configuration.
func (v *vaultState) setDirectory(c config.Directory) {
	v.guardCfg.Store(&dirstate.Guard{Percent: c.GuardPercent, MinUsers: c.GuardMinUsers, RespectLockout: c.RespectLockout})
}

// followedCopies are the keepers of the copies whose accounts are followed.
func (d *daemon) followedCopies() []*replicaDisk {
	var disks []*replicaDisk
	for _, sp := range d.profiles {
		if sp.cache != nil && sp.cache.disk != nil && !sp.cache.disk.keysOnly {
			disks = append(disks, sp.cache.disk)
		}
	}
	return disks
}

// registerReplicas makes the copies of a started generation the ones the
// store serves and loads those still empty.
func (v *vaultState) registerReplicas(disks []*replicaDisk) {
	v.repMu.Lock()
	v.replicas = disks
	v.repMu.Unlock()
	v.loadReplicas()
}

// loadReplicas runs after an unlock: pending copies are written and empty
// replicas take the copy on disk.
func (v *vaultState) loadReplicas() {
	v.repMu.Lock()
	disks := append([]*replicaDisk(nil), v.replicas...)
	v.repMu.Unlock()
	for _, p := range disks {
		if v.keys.scheme(p.upstream).Moving {
			p.recall()
		}
	}
	for _, p := range disks {
		p.load()
	}
	v.keys.kick() // a move may wait for the copies on disk
}

// vaultMode reports server.mode = vault.
func (v *vaultState) vaultMode() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.mode == "vault"
}

// replicaOptions completes the options of a new replica: in vault mode
// the guard and the copy on disk, in proxy mode, for a profile that checks
// a 2FA code, the accounts that leave the copy, for another one the keys of
// its accounts (SPEC §16.1). It returns the keeper of the copy (nil for the
// own directory and without [store]).
func (v *vaultState) replicaOptions(name, fp string, p *config.Profile, o *cache.ReplicaOptions) *replicaDisk {
	if v == nil {
		return nil
	}
	k := &replicaDisk{v: v, profile: name, upstream: o.Upstream, fp: fp}
	switch {
	case v.vaultMode():
		o.Guard = v.guard
		o.Expiry = v.expiry
	case v.own != nil:
		return nil
	case p.DirectoryCode():
		k.memory = true
	default:
		k.keysOnly = true
	}
	o.OnApply = k.save
	return k
}

var _ dirstate.ReplicaStore = (*store.Store)(nil)
