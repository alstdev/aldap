package main

// This file: the seals of the log of actions with personal data and its
// check (SPEC §42.4). Once a day, by UTC, the core checks the log and the
// history of the own directory and adds the end of the chain to the file
// in privacy.seal_dir, which lies outside the store. A seal that is not
// written and a log that does not match its seals are alerts of the role
// admin and events; they stop nothing.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/chain"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

const (
	// sealTicker is how often the core looks whether the seal of the day
	// is written.
	sealTicker = time.Hour
	// sealWait is how long the core waits for the volume of the seals.
	sealWait = 10 * time.Second
)

// errVolumeSilent: the volume of the seals does not answer.
var errVolumeSilent = errors.New("the volume of the seals does not answer")

// keyLastSeal keeps the last seal written, so a file that is gone or was
// put back from an older copy is noticed.
const keyLastSeal = "privacy_log_seal"

// lastSeal is the record keyLastSeal.
type lastSeal struct {
	Day string `json:"day"`
	chain.Head
}

// sealState keeps the state of the seals and of the last check.
type sealState struct {
	v    *vaultState
	kick chan struct{}
	// turn holds one pass or check at a time.
	turn sync.Mutex
	vol  volume

	mu  sync.Mutex
	dir string
	// reason says why the seal of the day is not written: a SealReason of
	// internal/api; "" when it is. since is when that began, told the day
	// of the last event about it.
	reason string
	since  time.Time
	told   string
	// last is the last seal in the file.
	last *chain.Point
	// checked is the last check and day its day; badSince when the checks
	// began to find a mismatch.
	checked  *logCheck
	day      string
	badSince time.Time
}

// logCheck is a check of the log with the keys of the accounts it names,
// which only a daemon turns into names.
type logCheck struct {
	api.LogCheck
	keys []string
}

func newSealState(v *vaultState, dir string) *sealState {
	return &sealState{v: v, dir: dir, kick: make(chan struct{}, 1)}
}

// configure follows privacy.seal_dir of a reload.
func (s *sealState) configure(dir string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	changed := s.dir != dir
	if changed {
		// Another file: what is known of the old one does not count.
		s.dir, s.last, s.day, s.told = dir, nil, "", ""
	}
	s.mu.Unlock()
	if changed {
		s.wake()
	}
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

// run writes the seal of every day until ctx ends.
func (s *sealState) run(ctx context.Context) {
	t := time.NewTicker(sealTicker)
	defer t.Stop()
	for {
		s.pass()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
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
func onVolume[T any](vol *volume, fn func() (T, error)) (T, error) {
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
	timeout := time.NewTimer(sealWait)
	defer timeout.Stop()
	select {
	case a := <-ch:
		return a.out, a.err
	case <-timeout.C:
		return none, errVolumeSilent
	}
}

// pass checks the log and writes the seal of the day unless both are done.
func (s *sealState) pass() {
	s.turn.Lock()
	defer s.turn.Unlock()
	v := s.v
	if v.Locked() || v.plog == nil {
		return
	}
	today := v.now().UTC().Format(time.DateOnly)
	s.mu.Lock()
	dir := s.dir
	checked := s.day == today
	sealed := s.last != nil && s.last.Day >= today && s.reason == ""
	s.mu.Unlock()
	if checked && sealed {
		return
	}
	if !checked {
		if _, err := s.check(dir); err != nil {
			v.logger().Error("log of actions with personal data not checked", "err", err)
			return
		}
	}
	if dir == "" {
		s.failed(api.SealNotSet, today, nil)
		return
	}
	err := s.seal(dir, today)
	switch {
	case err == nil, errors.Is(err, store.ErrLocked):
	case errors.Is(err, store.ErrCorrupted):
		// The check of the day found the damage and is an alert of its own.
		v.logger().Error("seal of the log of actions with personal data not written: the log does not open", "err", err)
	default:
		s.failed(api.SealUnavailable, today, err)
	}
}

// seal adds the line of the day unless the file has one of that day or a
// later one.
func (s *sealState) seal(dir, today string) error {
	v := s.v
	f, err := onVolume(&s.vol, func() (*chain.Seals, error) { return chain.OpenSeals(dir) })
	if err != nil {
		return err
	}
	last, ok := f.Last()
	add := !ok || last.Day < today
	if add {
		if last.Head, err = v.logHead(); err == nil {
			last.Day = today
		}
	}
	_, closed := onVolume(&s.vol, func() (struct{}, error) {
		if add && err == nil {
			err := f.Add(last)
			_ = f.Close() //nolint:errcheck // Add made sure of the line
			return struct{}{}, err
		}
		return struct{}{}, f.Close()
	})
	if err != nil || closed != nil {
		return errors.Join(err, closed)
	}
	if add {
		v.logger().Info("seal of the log of actions with personal data written", "day", today, "records", last.N)
	}
	if err := v.noteSeal(last); err != nil {
		return err
	}
	s.mu.Lock()
	s.last, s.reason, s.told = &last, "", ""
	s.mu.Unlock()
	return nil
}

// logHead is the end of the chain of the log for a seal, with the end of
// the history of the own directory noted in it.
func (v *vaultState) logHead() (chain.Head, error) {
	if v.dir == nil || !v.dir.Loaded() {
		return v.plog.Seal(nil)
	}
	head, err := v.dir.HistoryHead()
	if err != nil {
		return chain.Head{}, err
	}
	return v.plog.Seal(&head)
}

// noteSeal keeps the last seal written in the store.
func (v *vaultState) noteSeal(p chain.Point) error {
	raw, err := json.Marshal(lastSeal{Day: p.Day, Head: p.Head})
	if err != nil {
		return err
	}
	if old, err := v.st.Get(store.BucketSettings, keyLastSeal); err == nil && bytes.Equal(old, raw) {
		return nil
	}
	return v.st.Put(store.BucketSettings, keyLastSeal, raw)
}

// notedSeal is the last seal written; nil without one.
func (v *vaultState) notedSeal() (*chain.Point, error) {
	raw, err := v.st.Get(store.BucketSettings, keyLastSeal)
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
	return &chain.Point{Day: l.Day, Head: l.Head}, nil
}

// failed keeps why the seal of the day is not written and tells it once a
// day.
func (s *sealState) failed(reason, today string, err error) {
	v := s.v
	s.mu.Lock()
	if s.reason == "" {
		s.since = v.now()
	}
	tell := s.told != today || s.reason != reason
	s.reason, s.told = reason, today
	s.mu.Unlock()
	if !tell {
		return
	}
	if reason == api.SealNotSet {
		v.logger().Warn("the log of actions with personal data gets no seals: set privacy.seal_dir")
	} else {
		v.logger().Error("seal of the log of actions with personal data not written", "err", err)
	}
	v.ev.Emit(events.Event{Event: events.PrivacySealFailed, Level: events.LevelMedium, Data: map[string]any{"reason": reason}})
}

// verify checks the log at once.
func (s *sealState) verify() (logCheck, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	s.mu.Lock()
	dir := s.dir
	s.mu.Unlock()
	return s.check(dir)
}

// check compares the log, the history of the own directory and the seals
// of dir and keeps what it found; the caller has the turn.
func (s *sealState) check(dir string) (logCheck, error) {
	v := s.v
	out := logCheck{LogCheck: api.LogCheck{Checked: v.now().UTC().Truncate(time.Second), Mismatches: []api.LogMismatch{}}}
	var seals *chain.Seals
	if dir == "" {
		out.Seals = api.SealNotSet
	} else {
		var err error
		if seals, err = onVolume(&s.vol, func() (*chain.Seals, error) { return chain.ReadSeals(dir) }); err != nil {
			v.logger().Error("seals of the log of actions with personal data not read", "err", err)
			out.Seals = api.SealUnavailable
		}
	}
	var points []chain.Point
	if seals != nil {
		points = seals.Points
		out.SealDays = len(points)
		if last, ok := seals.Last(); ok {
			out.LastSeal = last.Day
		}
		bad, err := v.sealMissing(seals)
		if err != nil {
			return logCheck{}, err
		}
		out.add(api.LogOfSeals, bad, "")
	}
	log, err := v.plog.Check(points)
	if err != nil {
		return logCheck{}, err
	}
	out.Entries, out.Removed = log.Entries, log.Removed
	out.add(api.LogOfActions, log.Bad, log.Key)
	if v.dir != nil && v.dir.Loaded() {
		hist, err := v.dir.CheckHistory(log.Directory)
		if err != nil {
			return logCheck{}, err
		}
		out.History = hist.Records
		key := ""
		if hist.ID != "" {
			key = dirstate.IDKey(hist.ID)
		}
		out.add(api.LogOfDirectory, hist.Bad, key)
	}
	out.OK = len(out.Mismatches) == 0
	s.keep(out)
	return out, nil
}

// sealMissing compares the file with the last seal the core wrote.
func (v *vaultState) sealMissing(seals *chain.Seals) (*chain.Mismatch, error) {
	if seals.Bad != nil {
		return seals.Bad, nil
	}
	noted, err := v.notedSeal()
	if err != nil || noted == nil || seals.Has(*noted) {
		return nil, err
	}
	return &chain.Mismatch{Reason: chain.Gone, Date: noted.Day}, nil
}

// add adds a mismatch of one of the logs with the account of its record.
func (c *logCheck) add(log string, m *chain.Mismatch, key string) {
	if m == nil {
		return
	}
	out := api.LogMismatch{Log: log, Reason: m.Reason, Number: m.Number, To: m.To, Action: m.Action, Seal: m.Date}
	if !m.Time.IsZero() {
		at := m.Time.UTC()
		out.Time = &at
	}
	c.Mismatches, c.keys = append(c.Mismatches, out), append(c.keys, key)
}

// keep remembers a check and reports what does not match.
func (s *sealState) keep(c logCheck) {
	v := s.v
	s.mu.Lock()
	s.checked, s.day = &c, c.Checked.Format(time.DateOnly)
	switch {
	case c.OK:
		s.badSince = time.Time{}
	case s.badSince.IsZero():
		s.badSince = c.Checked
	}
	s.mu.Unlock()
	for i := range c.Mismatches {
		m := &c.Mismatches[i]
		// No name: the event goes to the logs and channels outside.
		data := map[string]any{"log": m.Log, "reason": m.Reason}
		if m.Number > 0 {
			data["number"] = m.Number
		}
		if m.Seal != "" {
			data["seal"] = m.Seal
		}
		v.logger().Error("the log of actions with personal data does not match", "log", m.Log, "reason", m.Reason, "number", m.Number, "seal", m.Seal)
		v.ev.Emit(events.Event{Event: events.PrivacyLogMismatch, Level: events.LevelHigh, Data: data})
	}
}

// alerts are the seal that is not written and the log that does not match.
func (s *sealState) alerts() []api.Alert {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []api.Alert
	if s.checked != nil && !s.checked.OK {
		out = append(out, api.Alert{Since: s.badSince, Reason: api.SealMismatch})
	}
	if s.reason != "" {
		out = append(out, api.Alert{Since: s.since, Reason: s.reason})
	}
	return out
}

// sealAlerts tells that the seal of the log is not written or that the
// log does not match (SPEC §42.4).
func (d *daemon) sealAlerts() []api.Alert {
	if v := d.state.vault; v != nil {
		return v.seals.alerts()
	}
	return nil
}

// logCheckView is a check with the names of the people it is about.
func (d *daemon) logCheckView(c *logCheck) api.LogCheck {
	out := c.LogCheck
	out.Mismatches = append([]api.LogMismatch{}, c.Mismatches...)
	for i, key := range c.keys {
		if key != "" && !privacy.IsNameKey(key) {
			out.Mismatches[i].Account = d.personOfKey(key).account
		}
	}
	return out
}

// PrivacyLogState implements api.Vault and webapi.Panel: the state of the
// seals and the last check.
func (c *controller) PrivacyLogState(context.Context) (api.LogSeals, error) {
	d := c.daemon()
	s, err := c.sealState()
	if err != nil {
		return api.LogSeals{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := api.LogSeals{State: s.reason}
	if s.dir == "" {
		out.State = api.SealNotSet
	}
	if s.last != nil {
		out.Last = s.last.Day
	}
	if s.checked != nil {
		view := d.logCheckView(s.checked)
		out.Check = &view
	}
	return out, nil
}

// VerifyPrivacyLog implements api.Vault and webapi.Panel.
func (c *controller) VerifyPrivacyLog(context.Context) (api.LogCheck, error) {
	s, err := c.sealState()
	if err != nil {
		return api.LogCheck{}, err
	}
	if s.v.Locked() {
		return api.LogCheck{}, api.ErrStoreLocked
	}
	out, err := s.verify()
	if err != nil {
		return api.LogCheck{}, vaultAPIError(err)
	}
	return c.daemon().logCheckView(&out), nil
}

func (c *controller) sealState() (*sealState, error) {
	v, err := c.vault()
	if err != nil {
		return nil, err
	}
	return v.seals, nil
}
