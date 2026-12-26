package main

// This file: whose access ended, kept outside the store (SPEC §42.12). The
// core writes into a file of privacy.seal_dir who was marked for deletion,
// disabled or blocked. A store restored from an older backup knows how far
// it had seen that file; what came after is repeated before anybody signs
// in. The file holds the record keys of the accounts alone.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

const (
	// endedTicker is how often the file is compared with the store;
	// every change of either does it at once.
	endedTicker = time.Hour
	// endedRetry is how soon the core tries again while the file cannot
	// be used or the name of a blocked account is not known yet.
	endedRetry = time.Minute
	// endedMissing is how long the alert about a missing file lasts.
	endedMissing = 7 * 24 * time.Hour
)

// keyEnded keeps how far the store has seen the file.
const keyEnded = "ended_access"

// endedRecord is the record keyEnded.
type endedRecord struct {
	// N is the number of the last line the store knows.
	N uint64 `json:"n"`
	// Missing is when the file was found gone or older than the store.
	Missing time.Time `json:"missing,omitzero"`
}

// endedAccess keeps the file and the store together.
type endedAccess struct {
	v    *vaultState
	kick chan struct{}
	vol  volume
	// turn holds one pass at a time; seen is the number of the last line
	// this process has repeated or written.
	turn sync.Mutex
	seen uint64

	mu  sync.Mutex
	dir string
	// reason says why the file is not written: an EndedReason of
	// internal/api; "" when it is. since is when that began, told the day
	// of the last event about it.
	reason string
	since  time.Time
	told   string
	// missing is endedRecord.Missing.
	missing time.Time
}

func newEndedAccess(v *vaultState, dir string) *endedAccess {
	return &endedAccess{v: v, dir: dir, kick: make(chan struct{}, 1)}
}

// configure follows privacy.seal_dir of a reload.
func (e *endedAccess) configure(dir string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	changed := e.dir != dir
	if changed {
		e.dir, e.reason, e.told = dir, "", ""
	}
	e.mu.Unlock()
	if changed {
		e.wake()
	}
}

// wake asks for a pass; it does not wait.
func (e *endedAccess) wake() {
	if e == nil {
		return
	}
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// run keeps the file and the store together until ctx ends.
func (e *endedAccess) run(ctx context.Context) {
	for {
		again := e.pass()
		t := time.NewTimer(again)
		select {
		case <-ctx.Done():
			t.Stop()
			// A change made just before the stop goes into the file too.
			select {
			case <-e.kick:
				e.pass()
			default:
			}
			return
		case <-t.C:
		case <-e.kick:
			t.Stop()
		}
	}
}

// folder is the directory of the file; "" without one.
func (e *endedAccess) folder() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dir
}

// mac is the MAC of the store, nil while it is locked: the lines are then
// taken as they are, which only keeps more accounts out until the unlock.
func (v *vaultState) mac() dirstate.MACFunc {
	if v.st.Locked() {
		return nil
	}
	return v.st.MAC
}

// record is how far the store has seen the file. A record that cannot be
// read counts as none: the whole file is then repeated.
func (e *endedAccess) record() endedRecord {
	var r endedRecord
	raw, err := e.v.st.Get(store.BucketSettings, keyEnded)
	if err == nil {
		err = json.Unmarshal(raw, &r)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		e.v.logger().Error("list of deleted and blocked people: the place in it not read, the whole list counts", "err", err)
		return endedRecord{}
	}
	return r
}

// open loads the blocks and the own directory with what the file says that
// the store has not seen: before the start serves anybody, and when the
// store is unlocked. The error is the one of the own directory.
func (e *endedAccess) open() error {
	e.turn.Lock()
	defer e.turn.Unlock()
	v := e.v
	list, ended := e.unseen()
	added, err := v.blocks.LoadWith(endedBlocks(ended, v.now()))
	if err != nil {
		v.logger().Error("Insigno blocks unreadable: their accounts stay blocked", "err", err)
	}
	if v.st.Locked() {
		return nil
	}
	again, dirErr := v.loadDirectory(ended)
	e.repeated(added, again)
	if list != nil && err == nil && dirErr == nil {
		e.seen = list.Last
	}
	return dirErr
}

// unseen reads the file and what of it the store has not seen; nil when
// there is no file or it cannot be read.
func (e *endedAccess) unseen() (*dirstate.EndList, map[string]dirstate.End) {
	dir := e.folder()
	if dir == "" {
		return nil, nil
	}
	list, err := onVolume(&e.vol, sealWait, func() (*dirstate.EndList, error) { return dirstate.ReadEndList(dir, e.v.mac()) })
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil // the first pass tells whether one should be there
	case err != nil:
		e.failed(api.EndedUnavailable, err)
		return nil, nil
	case e.v.st.Locked():
		return list, list.Ends
	}
	return list, list.After(max(e.record().N, e.seen))
}

// endedBlocks are the blocks of the list that hold at now.
func endedBlocks(ended map[string]dirstate.End, now time.Time) []dirstate.Block {
	var out []dirstate.Block
	for _, k := range sortedKeys(ended) {
		if x := ended[k]; x.BlockedAt(now) {
			out = append(out, dirstate.Block{Key: k, By: directory.By, Source: dirstate.SourceRestore, Created: x.Blocked, Until: x.Until})
		}
	}
	return out
}

// endAccess repeats in the own directory what the list says of its users.
func (v *vaultState) endAccess(ended map[string]dirstate.End) (directory.Repeated, error) {
	if len(ended) == 0 {
		return directory.Repeated{}, nil
	}
	users, err := v.dir.Access()
	if err != nil {
		return directory.Repeated{}, err
	}
	var list []directory.Ended
	for i := range users {
		x, ok := ended[dirstate.IDKey(users[i].ID)]
		if !ok || users[i].Gone {
			continue
		}
		u := directory.Ended{ID: users[i].ID, Deleted: x.Deleted, Disabled: x.Disabled, Expires: x.Expires}
		if x.Deleted.IsZero() && !x.Erased.IsZero() {
			u.Deleted, u.Gone = x.Closed(), true
		}
		list = append(list, u)
	}
	return v.dir.EndAccess(list)
}

// repeated tells what was repeated: an event without names, an entry in
// the log of actions with personal data for every block. The own directory
// keeps the history of its users itself.
func (e *endedAccess) repeated(blocks []dirstate.Block, n directory.Repeated) {
	if len(blocks) == 0 && n == (directory.Repeated{}) {
		return
	}
	v := e.v
	keys := make([]string, 0, len(blocks))
	for i := range blocks {
		keys = append(keys, blocks[i].Key)
	}
	if len(keys) > 0 && v.plog != nil {
		if err := v.plog.RecordAll(keys, privacy.LogEntry{Action: privacy.ActRestrict, What: []string{whatBlock}, Purpose: privacy.PurposeAccount}); err != nil {
			v.plog.Missed(len(keys))
			v.logger().Error("log of actions with personal data: entry not written", "action", privacy.ActRestrict, "err", err)
		}
	}
	v.logger().Warn("the store is older than the list of deleted and blocked people: what the list says was repeated", "deleted", n.Deleted, "disabled", n.Disabled, "expired", n.Expired, "blocked", len(blocks))
	v.ev.Emit(events.Event{Event: events.EndedAccessRepeated, Level: events.LevelHigh,
		Data: map[string]any{"deleted": n.Deleted, "disabled": n.Disabled, "expired": n.Expired, "blocked": len(blocks)}})
}

// pass repeats what the store has not seen, when the file could not be
// read before, and writes into the file what the store says now. It
// returns when to come again.
func (e *endedAccess) pass() time.Duration {
	e.turn.Lock()
	defer e.turn.Unlock()
	v := e.v
	dir := e.folder()
	if dir == "" || v.Locked() || (v.dir != nil && !v.dir.Loaded()) {
		return endedTicker
	}
	e.describe()
	switch err := e.sync(dir); {
	case errors.Is(err, store.ErrLocked):
		return endedTicker
	case err != nil:
		e.failed(api.EndedUnavailable, err)
		return endedRetry
	case len(v.blocks.Nameless()) > 0:
		return endedRetry
	}
	return endedTicker
}

// sync is one pass over the file of dir; the caller has the turn.
func (e *endedAccess) sync(dir string) error {
	v := e.v
	list, err := onVolume(&e.vol, sealWait, func() (*dirstate.EndList, error) { return dirstate.OpenEndList(dir, v.st.MAC) })
	if err != nil {
		return err
	}
	defer func() { _ = list.Close() }() //nolint:errcheck // Add made sure of the lines
	rec := e.record()
	if ended := list.After(max(rec.N, e.seen)); len(ended) > 0 {
		added, err := v.blocks.LoadWith(endedBlocks(ended, v.now()))
		if err != nil {
			return err
		}
		var again directory.Repeated
		if v.dir != nil {
			if again, err = v.endAccess(ended); err != nil {
				return err
			}
		}
		e.repeated(added, again)
	}
	missing := list.Last < rec.N
	var lines []dirstate.EndLine
	if missing || list.Last == 0 {
		lines = append(lines, dirstate.EndLine{At: v.now().UTC().Truncate(time.Second), What: dirstate.EndBegun, Key: v.st.ID()})
	}
	accounts, err := v.accessNow()
	if err != nil {
		return err
	}
	if lines = append(lines, list.Missing(v.now(), accounts)...); len(lines) > 0 {
		if _, err := onVolume(&e.vol, sealWait, func() (struct{}, error) { return struct{}{}, list.Add(rec.N, lines) }); err != nil {
			return err
		}
	}
	e.seen = list.Last
	next := endedRecord{N: max(rec.N, list.Last), Missing: rec.Missing}
	if missing {
		next.Missing = v.now().UTC().Truncate(time.Second)
	}
	if next != rec {
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if err := v.st.Put(store.BucketSettings, keyEnded, raw); err != nil {
			return err
		}
	}
	e.mu.Lock()
	e.missing = next.Missing
	e.mu.Unlock()
	if missing {
		v.logger().Error("the list of deleted and blocked people is gone or older than the store: a new one was begun", "dir", dir)
		v.ev.Emit(events.Event{Event: events.EndedAccessFailed, Level: events.LevelHigh, Data: map[string]any{"reason": api.EndedMissing}})
	}
	if list.Bad > 0 {
		e.failed(api.EndedDamaged, fmt.Errorf("%d lines this store did not write", list.Bad))
		return nil
	}
	e.mu.Lock()
	e.reason, e.told = "", ""
	e.mu.Unlock()
	return nil
}

// accessNow is what the store says of every account now.
func (v *vaultState) accessNow() (map[string]dirstate.Now, error) {
	out := map[string]dirstate.Now{}
	if v.dir != nil {
		users, err := v.dir.Access()
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			out[dirstate.IDKey(u.ID)] = dirstate.Now{Known: true, Gone: u.Gone, Deleted: u.Deleted, Disabled: u.Disabled, Expires: u.Expires}
		}
	}
	blocks, err := v.blocks.List()
	if err != nil {
		return nil, err
	}
	now := v.now()
	for i := range blocks {
		b := &blocks[i]
		if b.Pending {
			return nil, errors.New("the Insigno blocks cannot be read")
		}
		if b.Active(now) {
			n := out[b.Key]
			n.Blocked, n.Until = b.Created, b.Until
			out[b.Key] = n
		}
	}
	return out, nil
}

// describe gives the repeated blocks the names of their accounts once the
// own directory or a copy of the directory knows them.
func (e *endedAccess) describe() {
	v := e.v
	h := v.planned.Load()
	if h == nil || h.account == nil {
		return // the daemon is starting
	}
	for _, key := range v.blocks.Nameless() {
		a := h.account(key)
		if err := v.blocks.Describe(key, a.account, a.dn, a.upstream); err != nil {
			v.logger().Warn("the account of a block not noted", "err", err)
			return
		}
	}
}

// failed keeps why the file is not as it should be and tells it once a
// day.
func (e *endedAccess) failed(reason string, err error) {
	v := e.v
	now := v.now()
	today := now.UTC().Format(time.DateOnly)
	e.mu.Lock()
	if e.reason == "" {
		e.since = now
	}
	tell := e.told != today || e.reason != reason
	e.reason, e.told = reason, today
	e.mu.Unlock()
	if !tell {
		return
	}
	v.logger().Error("list of deleted and blocked people not kept", "reason", reason, "err", err)
	v.ev.Emit(events.Event{Event: events.EndedAccessFailed, Level: events.LevelHigh, Data: map[string]any{"reason": reason}})
}

// endedAlerts tells that the list of deleted and blocked people is not
// kept, or that the file with it was gone.
func (d *daemon) endedAlerts() []api.Alert {
	v := d.state.vault
	if v == nil {
		return nil
	}
	e := v.ended
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []api.Alert
	if e.reason != "" {
		out = append(out, api.Alert{Since: e.since, Reason: e.reason})
	}
	if !e.missing.IsZero() && v.now().Before(e.missing.Add(endedMissing)) {
		out = append(out, api.Alert{Since: e.missing, Reason: api.EndedMissing})
	}
	return out
}
