package main

// This file: the scheduled copies of the store ([store.backup], SPEC
// §16.1): the loop, its events and what /v1/store and the compliance page
// show of them.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// backupAfter is the timer of the scheduled copies; tests replace it
// before the daemon starts.
var backupAfter = time.After

// backupState runs the scheduled copies and keeps their state.
type backupState struct {
	cfg     config.StoreBackup
	now     func() time.Time
	started time.Time
	// sched also takes the copies asked for at once.
	sched *store.Schedule

	mu     sync.Mutex
	last   time.Time // the last successful copy; zero while there is none
	failed string    // the reason of the last failure after it
	// failedAt is when the copies started to fail.
	failedAt time.Time
	// ahead counts the copies named with a time after the clock of the
	// server; aheadAt is when they were found.
	ahead   int
	aheadAt time.Time
}

// look reads the directory of the copies: the newest one and those named
// with a time still to come, which count as no copy.
func (b *backupState) look(log *slog.Logger) {
	now := b.now()
	list, ahead, err := store.BackupsBefore(b.cfg.Dir, now)
	if err != nil {
		return // the run reports it
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(list) > 0 {
		b.last = list[0].Taken
	}
	if ahead > 0 && b.ahead == 0 {
		b.aheadAt = now
	}
	if ahead > 0 {
		log.Warn("copies of the store are named with a time after the clock of this server: they do not count and are not removed; check the clock, then remove or rename them", "dir", b.cfg.Dir, "copies", ahead)
	}
	b.ahead = ahead
}

// startBackups starts the scheduled copies of cfg.Store.Backup; nil when
// they are off.
func (v *vaultState) startBackups(cfg *config.Config) *backupState {
	bc := cfg.Store.Backup
	if !bc.Enabled() {
		return nil
	}
	b := &backupState{cfg: bc, now: vaultClock, started: vaultClock()}
	b.look(v.logger())
	sched := &store.Schedule{
		Dir: bc.Dir, Every: bc.Every.D(), Keep: bc.Keep,
		Write: v.st.WriteBackup,
		Done:  func(f store.BackupFile, removed []string) { v.backupDone(b, f, removed) },
		Failed: func(reason string, err error) {
			v.backupFailed(b, reason, err)
		},
		Now: vaultClock, After: backupAfter, Log: v.log,
	}
	b.sched = sched
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		sched.Run(v.ctx)
	}()
	return b
}

func (v *vaultState) backupDone(b *backupState, f store.BackupFile, removed []string) {
	b.mu.Lock()
	b.last, b.failed = f.Taken, ""
	b.mu.Unlock()
	b.look(v.logger())
	v.logger().Info("scheduled store copy written", "file", f.Name, "bytes", f.Bytes, "removed", removed)
	v.ev.Emit(events.Event{Event: events.StoreBackupDone, Level: events.LevelLow,
		Data: map[string]any{"file": f.Name, "bytes": f.Bytes, "keep": b.cfg.Keep}})
}

func (v *vaultState) backupFailed(b *backupState, reason string, err error) {
	b.mu.Lock()
	if b.failed == "" {
		b.failedAt = b.now()
	}
	b.failed = reason
	b.mu.Unlock()
	v.logger().Error("scheduled store copy failed: the copies already there stay", "reason", reason, "err", err)
	v.ev.Emit(events.Event{Event: events.StoreBackupFailed, Level: events.LevelHigh,
		Data: map[string]any{"reason": reason}})
}

// backupNow writes a copy into store.backup.dir at once (SPEC §33.3).
func (v *vaultState) backupNow(ctx context.Context) (api.BackupCopy, error) {
	b := v.bk
	if b == nil {
		return api.BackupCopy{}, api.ErrNoBackupDir
	}
	f, err := b.sched.RunNow(ctx)
	switch {
	case errors.Is(err, store.ErrBackupRecent):
		return api.BackupCopy{}, api.ErrBackupRecent
	case err != nil:
		// The reason, with the paths, is in the log and in
		// store_backup_failed; the answer names neither.
		return api.BackupCopy{}, fmt.Errorf("%w: the copy of the store failed: see the event store_backup_failed", api.ErrUnavailable)
	}
	return api.BackupCopy{File: f.Name, Taken: f.Taken, Bytes: f.Bytes}, nil
}

// staleFactor: a copy older than this many intervals is reported stale.
const staleFactor = 2

// view is what /v1/store shows of the scheduled copies.
func (b *backupState) view() *api.StoreBackup {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := &api.StoreBackup{Every: b.cfg.Every.String(), Keep: b.cfg.Keep, Failed: b.failed, Stale: b.staleLocked(), Ahead: b.ahead}
	if !b.last.IsZero() {
		last := b.last
		out.Last = &last
	}
	return out
}

// staleLocked tells that the last successful copy is older than twice
// every; with none yet, twice every passed since the start.
func (b *backupState) staleLocked() bool { return b.now().After(b.staleAt()) }

// staleAt is when the last successful copy becomes stale.
func (b *backupState) staleAt() time.Time {
	ref := b.last
	if ref.IsZero() {
		ref = b.started
	}
	return ref.Add(staleFactor * b.cfg.Every.D())
}

// compliance is what the compliance page takes of the scheduled copies.
func (b *backupState) compliance() privacy.BackupState {
	if b == nil {
		return privacy.BackupState{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := privacy.BackupState{On: true, Stale: b.staleLocked()}
	if !b.last.IsZero() {
		last := b.last
		out.Last = &last
	}
	return out
}

// backupDays is how long the data of a deleted person stays in the
// scheduled copies: keep × every, in whole days rounded up; 0 when they
// are off (SPEC §16.1, §27.2).
func backupDays(bc config.StoreBackup) int {
	if !bc.Enabled() || bc.Keep <= 0 || bc.Every.D() <= 0 {
		return 0
	}
	const day = 24 * time.Hour
	total := time.Duration(bc.Keep) * bc.Every.D()
	return int((total + day - 1) / day)
}

// errBackupReload refuses a reload that changes [store.backup].
var errBackupReload = errors.New("store.backup: a change needs a restart")

// checkBackupReload refuses a change of [store.backup] on a reload.
func checkBackupReload(cur, next config.StoreBackup) error {
	if cur != next {
		return errBackupReload
	}
	return nil
}
