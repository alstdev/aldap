package main

// This file: the check of the logs (SPEC §42.4, §43.6), once a day and on
// request: every log is compared with its chain, and the chains with the
// seals. What does not match is an event and an alert that stays until a
// check finds nothing; a log that cannot be read is one of its own, until a
// check reads it.

import (
	"context"
	"errors"
	"time"

	"aldap/internal/api"
	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// logCheck is a check of the logs with the keys of the accounts it names,
// which only a daemon turns into names.
type logCheck struct {
	api.LogCheck
	keys []string
}

// verify checks the logs at once.
func (s *sealState) verify() (logCheck, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	return s.check(s.where())
}

// check compares the logs with the seals of dir and keeps what it found;
// the caller has the turn. A log that cannot be read does not keep the
// others from being checked: it is one of Unchecked. An error is only a
// check that was ended, or a store that is locked meanwhile. The check
// writes nothing into a log.
func (s *sealState) check(dir string) (logCheck, error) {
	now := s.now()
	out := logCheck{LogCheck: api.LogCheck{Checked: now.UTC().Truncate(time.Second), Logs: []api.LogChecked{}, Mismatches: []api.LogMismatch{}}}
	// unread notes a log that could not be read.
	unread := func(log string, err error) error {
		if err == nil || errors.Is(err, chain.ErrStopped) || errors.Is(err, store.ErrLocked) {
			return err
		}
		s.logger().Error("a log is not checked", "log", log, "err", err)
		out.Unchecked = append(out.Unchecked, log)
		return nil
	}
	var seals *chain.Seals
	if dir == "" {
		out.Seals = api.SealNotSet
	} else {
		var err error
		if seals, err = onVolume(&s.vol, sealWait, func() (*chain.Seals, error) { return chain.ReadSeals(dir, now) }); err != nil {
			s.logger().Error("seals of the logs not read", "err", err)
			out.Seals, seals = api.SealUnavailable, nil
		}
	}
	if seals != nil {
		out.SealDays = len(seals.Seals)
		if last := seals.Last(); last != nil {
			out.LastSeal = last.When
		}
		bad, err := s.sealMissing(seals)
		if err := unread(api.LogOfSeals, err); err != nil {
			return logCheck{}, err
		}
		out.add(api.LogOfSeals, bad, "")
	}
	if s.v != nil {
		if err := s.checkStore(&out, seals, now, unread); err != nil {
			return logCheck{}, err
		}
	}
	if f := s.bus.File(); f != nil {
		got, err := f.Check(seals, s.ending.Load)
		if err != nil {
			return logCheck{}, err
		}
		if got.Unread != "" {
			s.logger().Error("a file of events cannot be read", "file", got.Unread)
		}
		out.Logs = append(out.Logs, api.LogChecked{Log: api.LogOfEvents, Records: got.Records, Lost: got.Lost})
		out.add(api.LogOfEvents, got.Bad, "")
	}
	out.OK = len(out.Mismatches) == 0 && len(out.Unchecked) == 0
	s.keep(out)
	return out, nil
}

// checkedLog is what the check of a log of the store read.
func checkedLog(name string, records, held int, lost uint64, noted chain.Noted) api.LogChecked {
	out := api.LogChecked{Log: name, Records: records, Unfinished: held, Lost: lost, Noted: noted.Records}
	if noted.Records > 0 {
		at := noted.At.UTC()
		out.NotedAt = &at
	}
	return out
}

// checkStore compares the logs of the store; unread takes the error of a
// log and returns the one that ends the check.
func (s *sealState) checkStore(out *logCheck, seals *chain.Seals, now time.Time, unread func(log string, err error) error) error {
	v := s.v
	if v.Locked() {
		return store.ErrLocked
	}
	v.filesMu.Lock()
	defer v.filesMu.Unlock()
	points := func(log string) []chain.Point {
		if seals == nil {
			return nil
		}
		return seals.Points(log)
	}
	log, err := v.plog.Check(points(chain.LogActions))
	if err == nil {
		out.Entries, out.Removed = log.Entries, log.Removed
		out.Logs = append(out.Logs, checkedLog(api.LogOfActions, log.Entries, 0, log.Lost, log.Noted))
		out.add(api.LogOfActions, log.Bad, log.Key)
	} else if err := unread(api.LogOfActions, err); err != nil {
		return err
	}
	own := v.dir != nil && v.dir.Loaded()
	if own {
		hist, err := v.dir.CheckHistory(append(log.Directory, points(chain.LogDirectory)...), privacy.RetentionCut(now))
		if err == nil {
			key := ""
			if hist.ID != "" {
				key = identity.UUIDKey(hist.ID)
			}
			out.History = hist.Records
			out.Logs = append(out.Logs, checkedLog(api.LogOfDirectory, hist.Records, 0, 0, hist.Noted))
			out.add(api.LogOfDirectory, hist.Bad, key)
		} else if err := unread(api.LogOfDirectory, err); err != nil {
			return err
		}
	}
	// options are what the check of a log kept for days compares with.
	options := func(log string, days int) chain.CheckOptions {
		o := chain.CheckOptions{Points: points(log), Lawful: now.AddDate(0, 0, -days), Stopped: s.ending.Load}
		if seals != nil {
			o.Kept, o.Lawful = seals.Kept(log), seals.Lawful(log, now, days)
		}
		return o
	}
	add := func(name string, st chain.State, err error) error {
		if err != nil {
			return unread(name, err)
		}
		out.Logs = append(out.Logs, checkedLog(name, st.Records, st.Held, st.Lost, st.Noted))
		out.add(name, st.Bad, st.Account)
		return nil
	}
	if days := v.signinDays(); v.history != nil && days >= 0 {
		if err := v.history.h.Flush(); err != nil {
			s.logger().Warn("sign-in history: records not written before the check", "err", err)
		}
		st, err := v.history.h.Check(options(chain.LogSignins, days))
		if err := add(api.LogOfSignins, st, err); err != nil {
			return err
		}
	}
	if days := v.valueDays(); days >= 0 {
		st, err := v.values.log.Check(options(chain.LogValues, days))
		if err := add(api.LogOfValues, st, err); err != nil {
			return err
		}
		if own {
			st, err := v.dir.CheckValues(options(chain.LogCardValues, days))
			if err := add(api.LogOfCardValues, st, err); err != nil {
				return err
			}
		}
	}
	return nil
}

// sealMissing compares the file with the last seal the core wrote. A record
// of that seal that does not open is a mismatch too: the next seal writes it
// anew.
func (s *sealState) sealMissing(seals *chain.Seals) (*chain.Mismatch, error) {
	if seals.Bad != nil {
		return seals.Bad, nil
	}
	noted, err := s.notedSeal()
	if errors.Is(err, store.ErrCorrupted) {
		return &chain.Mismatch{Reason: chain.Unreadable}, nil
	}
	if err != nil || noted == nil || seals.Has(noted) {
		return nil, err
	}
	return &chain.Mismatch{Reason: chain.Gone, Date: noted.When}, nil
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
	s.mu.Lock()
	s.checked, s.day = &c, c.Checked.Format(time.DateOnly)
	switch {
	case len(c.Mismatches) == 0:
		s.badSince = time.Time{}
	case s.badSince.IsZero():
		s.badSince = c.Checked
	}
	before := s.uncheckedSince
	s.uncheckedSince = make(map[string]time.Time, len(c.Unchecked))
	for _, log := range c.Unchecked {
		since, ok := before[log]
		if !ok {
			since = c.Checked
		}
		s.uncheckedSince[log] = since
	}
	s.mu.Unlock()
	for _, log := range c.Unchecked {
		s.ev.Emit(events.Event{Event: events.LogUnchecked, Level: events.LevelMedium, Data: map[string]any{"log": log}})
	}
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
		s.logger().Error("a log does not match", "log", m.Log, "reason", m.Reason, "number", m.Number, "seal", m.Seal)
		s.ev.Emit(events.Event{Event: events.LogMismatch, Level: events.LevelHigh, Data: data})
		switch m.Log {
		case api.LogOfActions, api.LogOfDirectory, api.LogOfSeals:
			s.ev.Emit(events.Event{Event: events.PrivacyLogMismatch, Level: events.LevelHigh, Data: data})
		}
	}
}

// logCheckView is a check with the names of the people it is about.
func (d *daemon) logCheckView(c *logCheck) api.LogCheck {
	out := c.LogCheck
	out.Mismatches = append([]api.LogMismatch{}, c.Mismatches...)
	for i, key := range c.keys {
		if key != "" && !privacy.IsNameKey(key) {
			if p, err := d.personOfKey(key); err == nil {
				out.Mismatches[i].Account = p.account
			}
		}
	}
	return out
}

// PrivacyLogState implements api.LogVerifier: the state of the seals and
// the last check.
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
		out.Last = s.last.When
	}
	if s.checked != nil {
		view := d.logCheckView(s.checked)
		out.Check = &view
	}
	return out, nil
}

// VerifyPrivacyLog implements api.LogVerifier.
func (c *controller) VerifyPrivacyLog(context.Context) (api.LogCheck, error) {
	s, err := c.sealState()
	if err != nil {
		return api.LogCheck{}, err
	}
	if s.v != nil && s.v.Locked() {
		return api.LogCheck{}, api.ErrStoreLocked
	}
	out, err := s.verify()
	if err != nil {
		return api.LogCheck{}, vaultAPIError(err)
	}
	return c.daemon().logCheckView(&out), nil
}

// sealState is the state of the seals; an error without a log to seal.
func (c *controller) sealState() (*sealState, error) {
	s := c.daemon().state.seals
	if s.v == nil && s.bus.File() == nil {
		return nil, api.ErrNoStore
	}
	return s, nil
}
