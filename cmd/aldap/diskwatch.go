package main

// This file: the free space of the volumes the server writes to (SPEC
// §42.2): the store, its scheduled copies, the event file and the seals of
// the log of actions with personal data. A volume
// that cannot be checked gives no alert and stops nothing: every check
// runs on its own, away from the sign-ins.

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"path/filepath"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
)

const (
	// diskEvery is the time between two checks.
	diskEvery = time.Minute
	// diskWait is how long a round waits for the volumes to answer.
	diskWait = 5 * time.Second
)

// Volumes by what the server keeps on them, in the order that names a
// volume several of them share.
const (
	volumeStore  = "store"
	volumeBackup = "backup"
	volumeEvents = "events"
	volumeSeals  = "seals"
)

// errDiskUnknown: the volume does not tell its size.
var errDiskUnknown = errors.New("the volume does not tell its free space")

// Of the disk watch; tests replace them before the daemon starts, and a
// watch keeps the ones it was made with.
var (
	diskFreeOf = diskFree
	diskAfter  = time.After
	diskClock  = time.Now
)

// watchedDir is one directory with what it is for.
type watchedDir struct{ name, dir string }

// watchedDirs lists the directories of cfg the server writes to.
func watchedDirs(cfg *config.Config) []watchedDir {
	var out []watchedDir
	if cfg.Store.Enabled() {
		out = append(out, watchedDir{volumeStore, cfg.Store.Dir})
		if cfg.Store.Backup.Enabled() {
			out = append(out, watchedDir{volumeBackup, cfg.Store.Backup.Dir})
		}
		if cfg.Privacy.SealDir != "" {
			out = append(out, watchedDir{volumeSeals, cfg.Privacy.SealDir})
		}
	}
	if cfg.Events.File.Enabled {
		out = append(out, watchedDir{volumeEvents, filepath.Dir(cfg.Events.File.Path)})
	}
	return out
}

// diskVolume is the last known state of one volume.
type diskVolume struct {
	name  string
	free  float64
	low   bool
	since time.Time
	// unknown: the last check did not reach the volume.
	unknown bool
}

// diskWatch keeps the state of the volumes across reloads.
type diskWatch struct {
	ev  events.Sink
	log *slog.Logger
	now func() time.Time
	// free asks a volume, after is the timer of the rounds.
	free  func(dir string) (percent float64, volume uint64, err error)
	after func(time.Duration) <-chan time.Time

	mu      sync.Mutex
	volumes map[uint64]*diskVolume
	// busy are the directories whose check has not returned yet, failed
	// those whose failure is in the log.
	busy, failed map[string]bool
}

func newDiskWatch(ev events.Sink, log *slog.Logger) *diskWatch {
	return &diskWatch{ev: ev, log: log, now: diskClock, free: diskFreeOf, after: diskAfter, volumes: map[uint64]*diskVolume{}, busy: map[string]bool{}, failed: map[string]bool{}}
}

// run checks the volumes of cfg until ctx ends.
func (w *diskWatch) run(ctx context.Context, cfg *config.Config) {
	for {
		w.check(ctx, watchedDirs(cfg), cfg.Server.DiskFreeWarnPercent)
		select {
		case <-ctx.Done():
			return
		case <-w.after(diskEvery):
		}
	}
}

// diskAnswer is the answer of one volume.
type diskAnswer struct {
	at     int
	free   float64
	volume uint64
	err    error
}

// check asks every volume once and reports what changed.
func (w *diskWatch) check(ctx context.Context, dirs []watchedDir, warn int) {
	answers := make([]*diskAnswer, len(dirs))
	ch := make(chan diskAnswer, len(dirs))
	asked := 0
	for i, d := range dirs {
		if !w.begin(d.dir) {
			continue // the volume still owes the last answer
		}
		asked++
		go func() {
			free, volume, err := w.free(d.dir)
			w.end(d.dir)
			ch <- diskAnswer{at: i, free: free, volume: volume, err: err}
		}()
	}
	timeout := time.NewTimer(diskWait)
	defer timeout.Stop()
	for ; asked > 0; asked-- {
		select {
		case a := <-ch:
			answers[a.at] = &a
		case <-timeout.C:
			asked = 1
		case <-ctx.Done():
			return
		}
	}
	w.apply(dirs, answers, warn)
}

func (w *diskWatch) begin(dir string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busy[dir] {
		return false
	}
	w.busy[dir] = true
	return true
}

func (w *diskWatch) end(dir string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.busy, dir)
}

// apply takes the answers of a round, sends disk_low and disk_ok for the
// volumes that changed and logs a volume that cannot be checked once.
func (w *diskWatch) apply(dirs []watchedDir, answers []*diskAnswer, warn int) {
	w.mu.Lock()
	seen, missing := map[uint64]bool{}, false
	var changed []diskVolume
	for i, d := range dirs {
		a := answers[i]
		if a == nil || a.err != nil {
			missing = true
			w.unreadLocked(d, a)
			continue
		}
		delete(w.failed, d.dir)
		if seen[a.volume] {
			continue
		}
		seen[a.volume] = true
		v := w.volumes[a.volume]
		if v == nil {
			v = &diskVolume{}
			w.volumes[a.volume] = v
		}
		v.name, v.free, v.unknown = d.name, a.free, false
		if low := a.free < float64(warn); low != v.low {
			v.low, v.since = low, w.now()
			changed = append(changed, *v)
		}
	}
	for id, v := range w.volumes {
		switch {
		case seen[id]:
		case missing:
			v.unknown = true
		default:
			delete(w.volumes, id)
		}
	}
	w.mu.Unlock()
	for _, v := range changed {
		kind, level := events.DiskOK, events.LevelLow
		if v.low {
			kind, level = events.DiskLow, events.LevelMedium
			w.log.Warn("disk space is running out", "volume", v.name, "free_percent", percentOf(v.free), "warn_percent", warn)
		} else {
			w.log.Info("enough disk space again", "volume", v.name, "free_percent", percentOf(v.free))
		}
		w.ev.Emit(events.Event{Event: kind, Level: level, Data: map[string]any{"volume": v.name, "free_percent": percentOf(v.free)}})
	}
}

// unreadLocked logs once that a volume cannot be checked.
func (w *diskWatch) unreadLocked(d watchedDir, a *diskAnswer) {
	if w.failed[d.dir] {
		return
	}
	w.failed[d.dir] = true
	err := errors.New("the volume does not answer")
	if a != nil {
		err = a.err
	}
	w.log.Warn("the free space of a volume cannot be read: it is not watched", "volume", d.name, "err", err)
}

// percentOf is the whole percent shown: 0 only for a volume without any.
func percentOf(free float64) int {
	if free > 0 && free < 1 {
		return 1
	}
	return int(math.Floor(free))
}

// alerts are the volumes that run out of space.
func (w *diskWatch) alerts() []api.Alert {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []api.Alert
	for _, name := range []string{volumeStore, volumeBackup, volumeSeals, volumeEvents} {
		for _, v := range w.volumes {
			if v.name == name && v.low && !v.unknown {
				free := percentOf(v.free)
				out = append(out, api.Alert{Since: v.since, Object: name, FreePercent: &free})
			}
		}
	}
	return out
}
