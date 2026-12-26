package main

// This file: the seals of the logs (SPEC §42.4, §43.6). Every log has a
// chain; once an hour, and when it stops, the core adds the ends of all of
// them as one line to the file in privacy.seal_dir, which lies outside the
// store. An hour without a new record has no line. A seal that is not
// written, records that are lost and a log that does not match (see
// logcheck.go) are alerts of the role admin and events; they stop nothing.
// proxy without a store seals its file of events.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/chain"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
)

const (
	// sealEvery is how often the core writes a seal, lostEvery how often
	// it looks for lost records.
	sealEvery = time.Hour
	lostEvery = time.Minute
	// sealWait is how long the core waits for the volume of the seals,
	// sealWaitStop when it stops.
	sealWait     = 10 * time.Second
	sealWaitStop = 3 * time.Second
	// lostAlert is how long the alert of lost records stays after the last
	// one.
	lostAlert = 24 * time.Hour
)

// errVolumeSilent: the volume of the seals does not answer.
var errVolumeSilent = errors.New("the volume of the seals does not answer")

// keyLastSeal keeps the last seal written, so a file that is gone or was
// put back from an older copy is noticed.
const keyLastSeal = "privacy_log_seal"

// lastSeal is the record keyLastSeal: the line, or the day and the end of
// the log of actions of a former version.
type lastSeal struct {
	Line string `json:"line,omitempty"`
	Day  string `json:"day,omitempty"`
	*chain.Head
}

// sealState keeps the state of the seals and of the last check. It belongs
// to the process, with a store or without.
type sealState struct {
	// v is the store; nil without one.
	v   *vaultState
	bus *events.Bus
	ev  events.Sink
	now func() time.Time

	kick   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
	// ending ends the check that goes on: a check of large logs takes
	// longer than a server has to stop.
	ending atomic.Bool
	// turn holds one pass or check at a time.
	turn sync.Mutex
	vol  volume

	mu  sync.Mutex
	log *slog.Logger
	dir string
	// reason says why no seal is written: a SealReason of internal/api; ""
	// when they are. since is when that began, told the day of the last
	// event about it.
	reason string
	since  time.Time
	told   string
	// last is the last seal in the file; it is noted in the store too.
	last *chain.SealLine
	// checked is the last check and day its day; badSince when the checks
	// began to find a mismatch, uncheckedSince when they began to fail to
	// read a log.
	checked        *logCheck
	day            string
	badSince       time.Time
	uncheckedSince map[string]time.Time
	// lost are the lost records of each log.
	lost map[string]*lostRecords
}

func newSealState(v *vaultState, bus *events.Bus, ev events.Sink, log *slog.Logger, dir string) *sealState {
	return &sealState{v: v, bus: bus, ev: ev, now: vaultClock, log: log, dir: dir, kick: make(chan struct{}, 1), lost: map[string]*lostRecords{}}
}

func (s *sealState) logger() *slog.Logger {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.log
}

// configure follows a reload and wakes the seals: another directory, or a
// term that belongs into a seal.
func (s *sealState) configure(cfg *config.Config, log *slog.Logger) {
	s.mu.Lock()
	s.log = log
	if dir := cfg.Privacy.SealDir; s.dir != dir {
		// Another file: what is known of the old one does not count.
		s.dir, s.last, s.day, s.told = dir, nil, "", ""
	}
	s.mu.Unlock()
	s.wake()
}

func (s *sealState) wake() {
	if s == nil {
		return
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// start writes the seals in the background until stop; once started it
// does nothing.
func (s *sealState) start() {
	if s.done != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	go func() {
		defer close(s.done)
		s.run(ctx)
	}()
}

func (s *sealState) run(ctx context.Context) {
	seal, lost := time.NewTicker(sealEvery), time.NewTicker(lostEvery)
	defer seal.Stop()
	defer lost.Stop()
	for {
		s.pass()
		s.watchLost()
		for again := false; !again; {
			select {
			case <-ctx.Done():
				return
			case <-seal.C:
				again = true
			case <-s.kick:
				again = true
			case <-lost.C:
				s.watchLost()
			}
		}
	}
}

// stop ends the passes, a check that goes on too; no other starts.
func (s *sealState) stop() {
	s.ending.Store(true)
	if s.done != nil {
		s.cancel()
		<-s.done
	}
}

// finish writes the last seal of the process: no log gets a record after
// it.
func (s *sealState) finish() {
	if s.done == nil {
		return // never started: nothing was served
	}
	s.turn.Lock()
	defer s.turn.Unlock()
	if dir := s.where(); dir != "" {
		if err := s.seal(dir, sealWaitStop); err != nil && !errors.Is(err, store.ErrLocked) {
			s.logger().Error("the last seal of the logs is not written", "err", err)
		}
	}
}

func (s *sealState) where() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dir
}

// volume is a mounted directory that may not answer.
type volume struct {
	mu sync.Mutex
	// busy: a call to it has not returned.
	busy bool
}

// onVolume runs fn, which reads or writes a file of the volume, and gives
// up when the volume does not answer; until it does, further calls fail at
// once.
func onVolume[T any](vol *volume, wait time.Duration, fn func() (T, error)) (T, error) {
	var none T
	vol.mu.Lock()
	if vol.busy {
		vol.mu.Unlock()
		return none, errVolumeSilent
	}
	vol.busy = true
	vol.mu.Unlock()
	type answer struct {
		out T
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		out, err := fn()
		vol.mu.Lock()
		vol.busy = false
		vol.mu.Unlock()
		ch <- answer{out, err}
	}()
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	select {
	case a := <-ch:
		return a.out, a.err
	case <-timeout.C:
		return none, errVolumeSilent
	}
}

// pass checks the logs once a day and writes a seal when one of them has a
// new record, whatever the check found: a log that is not sealed can be
// changed unseen.
func (s *sealState) pass() {
	s.turn.Lock()
	defer s.turn.Unlock()
	if s.v == nil && s.bus.File() == nil {
		return // no log
	}
	today := s.now().UTC().Format(time.DateOnly)
	s.mu.Lock()
	dir, checked := s.dir, s.day == today
	s.mu.Unlock()
	if !checked && (s.v == nil || !s.v.Locked()) {
		switch _, err := s.check(dir); {
		case errors.Is(err, chain.ErrStopped):
			return
		case err != nil:
			// The store is locked meanwhile: the next pass checks the logs.
			s.logger().Warn("the logs are not checked", "err", err)
		}
	}
	if dir == "" {
		if s.v != nil {
			s.failed(api.SealNotSet, today, nil)
		}
		return
	}
	switch err := s.seal(dir, sealWait); {
	case err == nil, errors.Is(err, store.ErrLocked):
	case errors.Is(err, store.ErrCorrupted):
		// The check of the day found the damage and is an alert of its own.
		s.logger().Error("a log is left out of the seal: it does not open", "err", err)
	default:
		s.failed(api.SealUnavailable, today, err)
	}
}

// ends are the ends of the chains of all logs there are; a log that does
// not open is left out and reported.
func (s *sealState) ends() ([]chain.End, error) {
	var out []chain.End
	var errs []error
	add := func(log, term string, first uint64, head chain.Head, ok bool, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", log, err))
		} else if ok && head.N > 0 {
			out = append(out, chain.End{Log: log, First: first, Head: head, Term: term})
		}
	}
	if v := s.v; v != nil && !v.Locked() {
		head, err := v.plog.Head()
		add(chain.LogActions, "", 0, head, true, err)
		own := v.dir != nil && v.dir.Loaded()
		if own {
			head, err = v.dir.HistoryHead()
			add(chain.LogDirectory, "", 0, head, true, err)
		}
		if days := v.signinDays(); v.history != nil && days >= 0 {
			first, head, ok, err := v.history.h.ChainEnd()
			add(chain.LogSignins, strconv.Itoa(days), first, head, ok, err)
		}
		if days := v.valueDays(); days >= 0 {
			first, head, ok, err := v.values.log.ChainEnd()
			add(chain.LogValues, strconv.Itoa(days), first, head, ok, err)
			if own {
				first, head, ok, err = v.dir.ValuesEnd()
				add(chain.LogCardValues, strconv.Itoa(days), first, head, ok, err)
			}
		}
	}
	if f := s.bus.File(); f != nil {
		head, term := f.End()
		add(f.SealName(), term, 0, head, true, nil)
	}
	return out, errors.Join(errs...)
}

// seal adds a line with the ends of the logs unless the last one has them;
// the caller has the turn.
func (s *sealState) seal(dir string, wait time.Duration) error {
	now := s.now()
	f, err := onVolume(&s.vol, wait, func() (*chain.Seals, error) { return chain.OpenSeals(dir, now) })
	if err != nil {
		return err
	}
	ends, damaged := s.ends()
	last := f.Last()
	add := !sealed(last, ends)
	if add {
		line := chain.NewSeal(now, ends)
		last = &line
	}
	if _, err := onVolume(&s.vol, wait, func() (struct{}, error) {
		if add {
			err := f.Add(*last)
			_ = f.Close() //nolint:errcheck // Add made sure of the line
			return struct{}{}, err
		}
		return struct{}{}, f.Close()
	}); err != nil {
		return err
	}
	if add {
		s.logger().Info("seal of the logs written", "time", last.When, "logs", len(ends))
	}
	s.mu.Lock()
	s.last, s.reason, s.told = last, "", ""
	s.mu.Unlock()
	return errors.Join(damaged, s.noteSeal(last))
}

// sealed reports whether the seal last has all of ends.
func sealed(last *chain.SealLine, ends []chain.End) bool {
	for i := range ends {
		var known *chain.End
		if last != nil {
			known = last.End(ends[i].Log)
		}
		if known == nil || known.N != ends[i].N || !bytes.Equal(known.Hash, ends[i].Hash) || known.Term != ends[i].Term {
			return false
		}
	}
	return true
}

// noteSeal keeps the last seal in the store.
func (s *sealState) noteSeal(p *chain.SealLine) error {
	if s.v == nil || s.v.Locked() || p == nil {
		return nil
	}
	raw, err := json.Marshal(lastSeal{Line: p.String()})
	if err != nil {
		return err
	}
	if old, err := s.v.st.Get(store.BucketSettings, keyLastSeal); err == nil && bytes.Equal(old, raw) {
		return nil
	}
	return s.v.st.Put(store.BucketSettings, keyLastSeal, raw)
}

// notedSeal is the last seal written: the one the process knows, or the
// one in the store; nil without one.
func (s *sealState) notedSeal() (*chain.SealLine, error) {
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	if last != nil || s.v == nil {
		return last, nil
	}
	raw, err := s.v.st.Get(store.BucketSettings, keyLastSeal)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l lastSeal
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("last seal: %w", store.ErrCorrupted)
	}
	if l.Line == "" && l.Head != nil {
		l.Line = fmt.Sprintf("%s %d %x", l.Day, l.N, l.Hash)
	}
	p, ok := chain.ParseSeal(l.Line)
	if !ok {
		return nil, fmt.Errorf("last seal: %w", store.ErrCorrupted)
	}
	return p, nil
}

// failed keeps why no seal is written and tells it once a day.
func (s *sealState) failed(reason, today string, err error) {
	s.mu.Lock()
	if s.reason == "" {
		s.since = s.now()
	}
	tell := s.told != today || s.reason != reason
	s.reason, s.told = reason, today
	s.mu.Unlock()
	if !tell {
		return
	}
	if reason == api.SealNotSet {
		s.logger().Warn("the logs get no seals: set privacy.seal_dir")
	} else {
		s.logger().Error("seal of the logs not written", "err", err)
	}
	s.ev.Emit(events.Event{Event: events.PrivacySealFailed, Level: events.LevelMedium, Data: map[string]any{"reason": reason}})
}

// lostRecords counts the records of a log that were never written.
type lostRecords struct {
	// seen is the count of the log, told how many of them the events said
	// and toldAt when the last event was.
	seen, told uint64
	toldAt     time.Time
	// since is when the first of them was missed, last when the last one
	// was.
	since, last time.Time
}

// losses are the counts of the lost records of every log.
func (s *sealState) losses() map[string]uint64 {
	out := map[string]uint64{}
	if v := s.v; v != nil {
		out[chain.LogActions] = v.plog.Lost()
		if v.history != nil {
			out[chain.LogSignins] = v.history.h.Dropped()
		}
		if v.values != nil {
			out[chain.LogValues] = v.values.log.Lost()
		}
		if v.dir != nil {
			out[chain.LogCardValues] = v.dir.ValuesLost()
		}
	}
	if f := s.bus.File(); f != nil {
		out[chain.LogEvents] = f.Losses()
	}
	return out
}

// watchLost reports the records lost since the last look: an event for a
// log at most once an hour, and an alert.
func (s *sealState) watchLost() {
	now := s.now()
	for log, n := range s.losses() {
		s.mu.Lock()
		l := s.lost[log]
		if l == nil || n < l.seen {
			// Another file of events counts from its start.
			l = &lostRecords{}
			s.lost[log] = l
		}
		if n > l.seen {
			if l.last.IsZero() || now.Sub(l.last) >= lostAlert {
				l.since = now
			}
			l.seen, l.last = n, now
		}
		count := l.seen - l.told
		tell := count > 0 && (l.toldAt.IsZero() || now.Sub(l.toldAt) >= sealEvery)
		if tell {
			l.told, l.toldAt = l.seen, now
		}
		s.mu.Unlock()
		if tell {
			s.logger().Error("records of a log are lost", "log", log, "count", count)
			s.ev.Emit(events.Event{Event: events.LogRecordsLost, Level: events.LevelMedium, Data: map[string]any{"log": log, "count": count}})
		}
	}
}

// alerts are the seal that is not written, the logs that do not match, those
// that cannot be read and the records that are lost.
func (s *sealState) alerts() []api.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []api.Alert
	if s.checked != nil && len(s.checked.Mismatches) > 0 {
		out = append(out, api.Alert{Since: s.badSince, Reason: api.SealMismatch})
	}
	if s.checked != nil {
		for _, log := range s.checked.Unchecked {
			out = append(out, api.Alert{Since: s.uncheckedSince[log], Reason: api.SealUnchecked, Object: log})
		}
	}
	if s.reason != "" {
		out = append(out, api.Alert{Since: s.since, Reason: s.reason})
	}
	for _, log := range []string{chain.LogActions, chain.LogSignins, chain.LogValues, chain.LogCardValues, chain.LogEvents} {
		if l := s.lost[log]; l != nil && !l.last.IsZero() && s.now().Sub(l.last) < lostAlert {
			out = append(out, api.Alert{Since: l.since, Reason: api.SealLost, Object: log})
		}
	}
	return out
}

// sealAlerts tells that the seals are not written, that a log does not
// match, that it cannot be read or that records are lost (SPEC §42.4, §43.6).
func (d *daemon) sealAlerts() []api.Alert { return d.state.seals.alerts() }
