package cache

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/upstream"
)

// retryAfterFailure bounds the wait before the next attempt after a
// failed sync (the regular interval applies when it is shorter).
const retryAfterFailure = 30 * time.Second

// ReplicaOptions configure a replica (profile cache.mode = replica).
type ReplicaOptions struct {
	// Profile and Upstream name the profile in events and logs.
	Profile, Upstream string
	// Interval is cache.sync_interval; Jitter (0..1) spreads it by ±Jitter.
	Interval time.Duration
	Jitter   float64
	Events   events.Sink
	Logger   *slog.Logger
	// Now and Rand ([0,1)) are the clock and the jitter source (tests).
	Now  func() time.Time
	Rand func() float64
	// Guard compares a new copy with the current one (SPEC §17.3); hold
	// keeps the new copy for review instead of applying it. Nil: every
	// complete sync is applied (proxy mode).
	Guard func(cur, next any) (diff dirstate.Diff, hold bool)
	// Expiry compares the end dates of a copy that becomes the current one
	// with the copy it replaces (SPEC §17.3); warn emits
	// sync_expiry_warning. Nothing is held for it. Nil: no warning (proxy
	// mode).
	Expiry func(cur, next any) (diff dirstate.ExpiryDiff, warn bool)
	// OnApply is called with every copy that becomes the current one by a
	// sync or an approval (the copy on disk, SPEC §17.1); not for Restore.
	OnApply func(s *Snapshot)
	// Publish makes data the current copy: it calls set once with the data
	// to serve, which what other copies hold may change (Revise). Nil: the
	// data is served as it is.
	Publish func(data any, set func(data any))
}

// Sources of the current copy.
const (
	SourceUpstream = "upstream"
	SourceDisk     = "disk"
)

// Snapshot is one synced copy of a profile. Data belongs to the caller
// (the directory); Entries counts its users.
type Snapshot struct {
	Data    any
	Entries int
	At      time.Time
	// Source is SourceUpstream, or SourceDisk for a copy read at start.
	Source string
}

// Held is a synced copy the guard keeps for review (SPEC §17.3).
type Held struct {
	// ID names this snapshot: a decision for another one is refused.
	ID   string
	Snap Snapshot
	Diff dirstate.Diff
	// Since is when the hold started; a newer snapshot keeps it.
	Since time.Time
}

// Errors of Decide.
var (
	ErrNoHeld      = errors.New("no snapshot is held for review")
	ErrHeldChanged = errors.New("a newer snapshot is held: review it again")
)

// SyncFunc fetches a complete copy of the profile from the upstream.
type SyncFunc func(ctx context.Context) (data any, entries int, err error)

// Replica keeps the last complete copy of a profile in memory and renews
// it in the background (SPEC §5.1 replica). A failed sync keeps the copy
// it has and emits replica_sync_failed. It outlives reloads that leave the
// profile unchanged; Run is started by each daemon generation.
type Replica struct {
	o      ReplicaOptions
	snap   atomic.Pointer[Snapshot]
	syncMu sync.Mutex
	force  chan struct{}

	mu          sync.Mutex
	lastAttempt time.Time
	lastFailed  bool
	restored    bool // the copy came from disk: sync at once

	// stateMu orders the changes of snap and held (sync, decisions).
	stateMu sync.Mutex
	held    atomic.Pointer[Held]
}

// NewReplica builds an empty replica.
func NewReplica(o ReplicaOptions) *Replica {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = mrand.Float64
	}
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Interval <= 0 {
		o.Interval = 5 * time.Minute
	}
	return &Replica{o: o, force: make(chan struct{}, 1)}
}

// Current returns the synced copy, if any.
func (r *Replica) Current() (data any, at time.Time, ok bool) {
	s := r.snap.Load()
	if s == nil {
		return nil, time.Time{}, false
	}
	return s.Data, s.At, true
}

// publish makes s the current copy and returns it as it is served, with the
// one it replaced; the caller holds stateMu.
func (r *Replica) publish(s Snapshot) (cur, prev *Snapshot) {
	set := func(data any) {
		s.Data = data
		cur, prev = &s, r.snap.Swap(&s)
	}
	if r.o.Publish == nil {
		set(s.Data)
	} else {
		r.o.Publish(s.Data, set)
		cur = r.snap.Load() // with what Revise made of it meanwhile
	}
	return cur, prev
}

// Revise replaces the data of the current copy with what fn makes of it,
// unless fn reports no change; its age and origin stay. fn may be called
// again when the copy changes meanwhile.
func (r *Replica) Revise(fn func(data any) (revised any, changed bool)) {
	for {
		s := r.snap.Load()
		if s == nil {
			return
		}
		data, changed := fn(s.Data)
		if !changed {
			return
		}
		next := *s
		next.Data = data
		if r.snap.CompareAndSwap(s, &next) {
			return
		}
	}
}

// Stats returns the age and the entry count of the copy (ok = synced once).
func (r *Replica) Stats() (age time.Duration, entries int, ok bool) {
	s := r.snap.Load()
	if s == nil {
		return 0, 0, false
	}
	return r.o.Now().Sub(s.At), s.Entries, true
}

// Snapshot returns the current copy (nil before the first sync).
func (r *Replica) Snapshot() *Snapshot { return r.snap.Load() }

// Restore makes a copy read from disk the current one when the replica has
// none yet (SPEC §17.1); a replica that has not tried a sync yet starts
// one at once, and the guard compares the new copy with this one. It reports whether the copy was taken.
func (r *Replica) Restore(s Snapshot) bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	s.Source = SourceDisk
	if r.snap.Load() != nil {
		return false
	}
	r.publish(s)
	r.mu.Lock()
	r.restored = true
	r.mu.Unlock()
	r.o.Logger.Info("replica loaded from disk", "profile", r.o.Profile, "entries", s.Entries, "age_s", int(r.o.Now().Sub(s.At)/time.Second))
	return true
}

// Recheck compares the current copy, applied before the copy on disk
// could be read (the store was locked at start), with that copy as a
// sync is compared with the copy in force (SPEC §17.3: only a sync
// without any copy is not guarded). When the guard holds the change, the
// copy from disk becomes the current one and the other is held for
// review (sync_held). It reports whether it held.
func (r *Replica) Recheck(disk Snapshot) bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	cur := r.snap.Load()
	if cur == nil || r.o.Guard == nil {
		return false
	}
	d, hold := r.o.Guard(disk.Data, cur.Data)
	if !hold {
		r.expiryCheck(disk.Data, cur.Data)
		return false
	}
	disk.Source = SourceDisk
	r.publish(disk)
	r.hold(cur, d)
	return true
}

// HeldSnapshot returns the snapshot held for review, if any.
func (r *Replica) HeldSnapshot() (*Held, bool) {
	h := r.held.Load()
	return h, h != nil
}

// Decide approves or rejects the held snapshot named id (SPEC §17.3): an
// approved one becomes the current copy, a rejected one is dropped; the
// current copy stays and the next sync is compared with it. by names the
// administrator (event data.by).
func (r *Replica) Decide(id string, approve bool, by string) (*Held, error) {
	r.stateMu.Lock()
	h := r.held.Load()
	switch {
	case h == nil:
		r.stateMu.Unlock()
		return nil, ErrNoHeld
	case id != "" && id != h.ID:
		r.stateMu.Unlock()
		return nil, ErrHeldChanged
	}
	r.held.Store(nil)
	kind, level := events.SyncRejected, events.LevelMedium
	var cur, prev *Snapshot
	if approve {
		cur, prev = r.publish(h.Snap)
		kind = events.SyncApproved
	}
	r.stateMu.Unlock()
	if approve && r.o.OnApply != nil {
		r.o.OnApply(cur)
	}
	r.o.Events.Emit(r.guardEvent(kind, level, h.Diff, by))
	if approve && prev != nil {
		r.expiryCheck(prev.Data, h.Snap.Data)
	}
	r.o.Logger.Info("held replica snapshot decided", "profile", r.o.Profile, "decision", kind, "by", by, "lost", h.Diff.Lost)
	return h, nil
}

// guardEvent builds sync_held / sync_approved / sync_rejected.
func (r *Replica) guardEvent(kind, level string, d dirstate.Diff, by string) events.Event {
	data := map[string]any{"profile": r.o.Profile, "before": d.Before, "lost": d.Lost, "percent": d.Percent}
	if by != "" {
		data["by"] = by
	}
	return events.Event{Event: kind, Level: level, Profile: r.o.Profile, Upstream: r.o.Upstream, Data: data}
}

// Trigger asks the running loop for a sync now (aldapctl sync,
// POST /v1/profiles/{name}/sync); a request already pending absorbs it.
func (r *Replica) Trigger() {
	select {
	case r.force <- struct{}{}:
	default:
	}
}

// Sync fetches a new copy now. Syncs are serialized; the copy is replaced
// only by a complete successful fetch.
func (r *Replica) Sync(ctx context.Context, fn SyncFunc) error {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()
	start := r.o.Now()
	data, n, err := fn(ctx)
	r.mu.Lock()
	r.lastAttempt, r.lastFailed = r.o.Now(), err != nil
	r.mu.Unlock()
	prev := r.snap.Load()
	ageS := 0
	if prev != nil {
		ageS = int(r.o.Now().Sub(prev.At) / time.Second)
	}
	ev := events.Event{Profile: r.o.Profile, Upstream: r.o.Upstream, Duration: r.o.Now().Sub(start)}
	if err != nil {
		kept := 0
		if prev != nil {
			kept = prev.Entries
		}
		ev.Event, ev.Level, ev.Reason = events.ReplicaSyncFailed, events.LevelMedium, syncReason(err)
		ev.Data = map[string]any{"age_s": ageS, "entries": kept}
		r.o.Events.Emit(ev)
		r.o.Logger.Warn("replica sync failed, keeping the last copy", "profile", r.o.Profile, "age_s", ageS, "entries", kept, "err", err)
		return err
	}
	next := &Snapshot{Data: data, Entries: n, At: r.o.Now(), Source: SourceUpstream}
	r.stateMu.Lock()
	cur := r.snap.Load()
	if cur != nil && r.o.Guard != nil {
		if d, hold := r.o.Guard(cur.Data, data); hold {
			r.hold(next, d)
			r.stateMu.Unlock()
			return nil
		}
	}
	next, _ = r.publish(*next)
	superseded := r.held.Swap(nil)
	r.stateMu.Unlock()
	if superseded != nil {
		r.o.Logger.Info("held replica snapshot superseded by a sync within the guard", "profile", r.o.Profile, "entries", n)
	}
	if r.o.OnApply != nil {
		r.o.OnApply(next)
	}
	ev.Event, ev.Level = events.ReplicaSynced, events.LevelLow
	ev.Data = map[string]any{"age_s": ageS, "entries": n}
	r.o.Events.Emit(ev)
	r.o.Logger.Info("replica synced", "profile", r.o.Profile, "entries", n)
	if cur != nil {
		r.expiryCheck(cur.Data, data)
	}
	return nil
}

// expiryCheck emits sync_expiry_warning when the copy that became the
// current one sets or moves earlier the end dates of too many accounts of
// the copy it replaced (SPEC §17.3). The copy is applied all the same.
func (r *Replica) expiryCheck(cur, next any) {
	if r.o.Expiry == nil {
		return
	}
	d, warn := r.o.Expiry(cur, next)
	if !warn {
		return
	}
	data := map[string]any{"profile": r.o.Profile, "before": d.Before, "changed": d.Changed, "percent": d.Percent,
		"earliest": d.Earliest.UTC().Format(time.RFC3339)}
	r.o.Events.Emit(events.Event{Event: events.SyncExpiryWarning, Level: events.LevelHigh, Profile: r.o.Profile, Upstream: r.o.Upstream, Data: data})
	r.o.Logger.Warn("replica sync sets or moves earlier the end dates of many accounts", "profile", r.o.Profile,
		"before", d.Before, "changed", d.Changed, "percent", d.Percent, "earliest", d.Earliest.UTC().Format(time.RFC3339))
}

// hold keeps a new copy for review (stateMu held). sync_held is emitted
// when a hold starts and when a newer snapshot changes what is lost.
func (r *Replica) hold(next *Snapshot, d dirstate.Diff) {
	h := &Held{ID: newHeldID(), Snap: *next, Diff: d, Since: next.At}
	if cur := r.held.Load(); cur != nil {
		h.Since = cur.Since
	}
	prev := r.held.Swap(h)
	if prev == nil || prev.Diff.Lost != d.Lost || prev.Diff.Before != d.Before {
		r.o.Events.Emit(r.guardEvent(events.SyncHeld, events.LevelHigh, d, ""))
	}
	r.o.Logger.Warn("replica sync held for review: the current copy stays", "profile", r.o.Profile,
		"before", d.Before, "lost", d.Lost, "percent", d.Percent)
}

// newHeldID returns a random identifier of a held snapshot.
func newHeldID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return hex.EncodeToString(b)
}

func syncReason(err error) string {
	switch {
	case errors.Is(err, upstream.ErrUnavailable), errors.Is(err, upstream.ErrClosed), errors.Is(err, upstream.ErrPoolExhausted):
		return "upstream_unavailable"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	}
	return "upstream_error"
}

// delay is the wait before the next sync: none without a copy or after a
// trigger, the jittered interval after the last success, at most
// retryAfterFailure after a failure.
func (r *Replica) delay() time.Duration {
	r.mu.Lock()
	last, failed, restored := r.lastAttempt, r.lastFailed, r.restored
	r.mu.Unlock()
	if restored && last.IsZero() {
		return 0 // a copy from disk is renewed at once
	}
	s := r.snap.Load()
	if last.IsZero() && s != nil {
		last = s.At // a copy kept across a reload
	}
	if last.IsZero() {
		return 0
	}
	j := min(max(r.o.Jitter, 0), 1)
	interval := time.Duration(float64(r.o.Interval) * (1 + j*(2*r.o.Rand()-1)))
	if failed {
		interval = min(interval, retryAfterFailure)
	}
	return max(interval-r.o.Now().Sub(last), 0)
}

// Run syncs at once when there is no copy, then every jittered interval
// or on Trigger, until ctx ends.
func (r *Replica) Run(ctx context.Context, fn SyncFunc) {
	for {
		t := time.NewTimer(r.delay())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-r.force:
			t.Stop()
		}
		_ = r.Sync(ctx, fn) //nolint:errcheck // reported by event and log
	}
}
