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
// store is unlocked. It lives as long as its profileCache.
type replicaDisk struct {
	v       *vaultState
	profile string
	fp      string
	rep     *cache.Replica
	// dir encodes and decodes the copy: the Directory of the newest
	// generation built for this profile configuration.
	dir atomic.Pointer[vdir.Directory]

	mu      sync.Mutex
	pending *cache.Snapshot // applied while the store was locked
}

// save is cache.ReplicaOptions.OnApply.
func (p *replicaDisk) save(s *cache.Snapshot) {
	if p.v.st.Locked() {
		p.mu.Lock()
		p.pending = s
		p.mu.Unlock()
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
}

// load gives the replica the copy on disk when it has none (store
// unlocked); a pending copy is written first.
func (p *replicaDisk) load() {
	if p.v.st.Locked() {
		return
	}
	p.mu.Lock()
	pending := p.pending
	p.pending = nil
	p.mu.Unlock()
	if pending != nil {
		p.write(pending)
	}
	if p.rep.Snapshot() != nil {
		return
	}
	d := p.dir.Load()
	if d == nil {
		return
	}
	log := p.v.logger()
	rec, err := dirstate.LoadReplica(p.v.st, p.profile, p.fp)
	switch {
	case errors.Is(err, dirstate.ErrNoCopy):
		log.Info("no directory copy on disk for this profile configuration", "profile", p.profile)
		return
	case err != nil:
		log.Warn("directory copy on disk not read", "profile", p.profile, "err", err)
		return
	}
	data, n, err := d.DecodeReplica(rec.Data)
	if err != nil {
		log.Warn("directory copy on disk not read", "profile", p.profile, "err", err)
		return
	}
	p.rep.Restore(cache.Snapshot{Data: data, Entries: n, At: rec.At})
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

// setDirectory takes the [directory] settings of a started configuration.
func (v *vaultState) setDirectory(c config.Directory) {
	v.guardCfg.Store(&dirstate.Guard{Percent: c.GuardPercent, MinUsers: c.GuardMinUsers, RespectLockout: c.RespectLockout})
}

// registerReplicas makes the copies of a started generation the ones the
// store serves and loads those still empty.
func (v *vaultState) registerReplicas(disks []*replicaDisk) {
	v.repMu.Lock()
	v.replicas = disks
	v.repMu.Unlock()
	for _, p := range disks {
		p.load()
	}
}

// loadReplicas runs after an unlock: pending copies are written and empty
// replicas take the copy on disk.
func (v *vaultState) loadReplicas() {
	v.repMu.Lock()
	disks := append([]*replicaDisk(nil), v.replicas...)
	v.repMu.Unlock()
	for _, p := range disks {
		p.load()
	}
}

// vaultMode reports server.mode = vault.
func (v *vaultState) vaultMode() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.mode == "vault"
}

// replicaOptions completes the options of a new replica in vault mode:
// the guard and the copy on disk. It returns the disk keeper (nil in
// proxy mode or without [store]).
func (v *vaultState) replicaOptions(name, fp string, o *cache.ReplicaOptions) *replicaDisk {
	if v == nil || !v.vaultMode() {
		return nil
	}
	p := &replicaDisk{v: v, profile: name, fp: fp}
	o.Guard = v.guard
	o.OnApply = p.save
	return p
}

var _ dirstate.ReplicaStore = (*store.Store)(nil)
