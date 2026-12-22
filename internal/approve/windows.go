package approve

// This file: sign-in opened ahead (approve_mode = "ahead", SPEC §36.5). The
// person opens sign-in to one application for a short time; a bind whose
// password was right gets in while the window is open and is refused at once
// without one. Both are listed for the person, who may say «This was not me»
// about each. Windows and lists live in memory: a restart closes the
// windows.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"aldap/internal/events"
)

// WindowClosed refuses a bind to an application whose sign-in the person
// did not open.
const WindowClosed Decision = "window_closed"

// Ends of a window (approval_window_closed data.reason).
const (
	EndExpired = "expired"
	EndPerson  = "person"
	EndNotMe   = "not_me"
)

// Bounds of the list of sign-ins of an account.
const (
	// MaxEntries is how many sign-ins of an account are listed; repeats
	// of one are one entry.
	MaxEntries = 10
	// EntryMemory is how long a sign-in is listed.
	EntryMemory = 24 * time.Hour
)

// ErrPaused refuses a window while the approvals of the account are paused.
var ErrPaused = errors.New("approve: the approvals of the account are paused")

// Window is sign-in to one application a person opened.
type Window struct {
	Key, Account, Profile string
	Opened, Until         time.Time
	// By is the channel the window was opened from.
	By string
}

// window is a Window with the timer that reports its end.
type window struct {
	Window
	timer *time.Timer
}

// spot is an application of an account.
type spot struct{ key, profile string }

// Entry is a sign-in to an application whose sign-in is opened ahead: into
// an open window, or an attempt without one (Refused). Repeats from the
// same address are one entry.
type Entry struct {
	ID           string
	Key, Account string
	Profile, IP  string
	// At is the time of the last of Count sign-ins.
	At      time.Time
	Count   int
	Refused bool
	// window is when the window opened that let the sign-in in.
	window time.Time
}

// Enter decides on a bind whose password was right to an application whose
// sign-in is opened ahead: Approved while the window is open, else
// WindowClosed, Paused, or Canceled while the core stops. Nobody is asked
// and nothing waits. since is when the 2FA of the account was connected: a
// window from before it, opened with another 2FA, opens nothing, as one
// opened from a channel the application no longer takes answers from.
func (q *Queue) Enter(a Ask, since time.Time) (Decision, error) {
	id, err := q.newID()
	if err != nil {
		return Canceled, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return Canceled, nil
	}
	now := q.o.Now()
	q.sweepLocked(now)
	if p := q.people[a.Key]; p != nil && now.Before(p.paused) {
		return Paused, nil
	}
	e := Entry{ID: id, Key: a.Key, Account: a.Account, Profile: a.Profile, IP: a.IP, At: now, Count: 1}
	w := q.windows[spot{a.Key, a.Profile}]
	if w == nil || w.Opened.Before(since) || !slices.Contains(a.By, w.By) {
		e.Refused = true
		q.noteLocked(e)
		return WindowClosed, nil
	}
	e.window = w.Opened
	q.noteLocked(e)
	q.o.Events.Emit(events.Event{Event: events.ApprovalWindowUsed, Level: events.LevelLow, Account: a.Account, Profile: a.Profile, ConnID: a.Conn, ClientIP: a.IP})
	return Approved, nil
}

// noteLocked lists e for its person.
func (q *Queue) noteLocked(e Entry) {
	list := q.entries[e.Key]
	if i := slices.IndexFunc(list, func(o Entry) bool {
		return o.Profile == e.Profile && o.IP == e.IP && o.Refused == e.Refused && o.window.Equal(e.window)
	}); i >= 0 {
		e.ID, e.Count = list[i].ID, list[i].Count+1
		list = slices.Delete(list, i, i+1)
	}
	list = append(list, e)
	q.entries[e.Key] = list[max(0, len(list)-MaxEntries):]
}

// OpenWindow opens sign-in of the account to the application for the time
// d, by the channel the person used; an open window starts anew. ErrPaused
// while the approvals of the account are paused.
func (q *Queue) OpenWindow(key, account, profile, by string, d time.Duration) (Window, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return Window{}, ErrGone
	}
	now := q.o.Now()
	q.sweepLocked(now)
	if p := q.people[key]; p != nil {
		if now.Before(p.paused) {
			return Window{}, ErrPaused
		}
		// The person is here and signs in: the run of refusals ends, as
		// with an approval.
		p.unanswered, p.denied = 0, 0
	}
	at := spot{key, profile}
	if old := q.windows[at]; old != nil {
		old.timer.Stop()
	}
	w := &window{Window: Window{Key: key, Account: account, Profile: profile, Opened: now, Until: now.Add(d), By: by}}
	// The timer only reports the end in time: whether a window is open is
	// told by its time.
	w.timer = time.AfterFunc(d, q.sweep)
	q.windows[at] = w
	q.windowEventLocked(events.ApprovalWindowOpened, w, map[string]any{"until": w.Until.UTC().Format(time.RFC3339), "by": by})
	return w.Window, nil
}

// CloseWindow closes the window of the account for the application; ErrGone
// when none is open.
func (q *Queue) CloseWindow(key, profile string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sweepLocked(q.o.Now())
	w := q.windows[spot{key, profile}]
	if w == nil {
		return ErrGone
	}
	q.closeLocked(w, EndPerson)
	return nil
}

// Windows returns the open windows of the account key.
func (q *Queue) Windows(key string) []Window {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sweepLocked(q.o.Now())
	var out []Window
	for at, w := range q.windows {
		if at.key == key {
			out = append(out, w.Window)
		}
	}
	return out
}

// Entries returns the listed sign-ins of the account key, newest first.
func (q *Queue) Entries(key string) []Entry {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sweepLocked(q.o.Now())
	out := slices.Clone(q.entries[key])
	slices.Reverse(out)
	return out
}

// Disown takes «This was not me» about the listed sign-in id of the account
// key: it leaves the list, the window of its application closes and the
// denial counts as one of a request. ErrGone: no such sign-in is listed.
func (q *Queue) Disown(id, key, by string) (Entry, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.o.Now()
	q.sweepLocked(now)
	i := slices.IndexFunc(q.entries[key], func(e Entry) bool { return e.ID == id })
	if i < 0 {
		return Entry{}, ErrGone
	}
	e := q.entries[key][i]
	q.entries[key] = slices.Delete(q.entries[key], i, i+1)
	if w := q.windows[spot{key, e.Profile}]; w != nil {
		q.closeLocked(w, EndNotMe)
	}
	r := &Waiting{Request: Request{ID: e.ID, Key: key, Account: e.Account, Profile: e.Profile, IP: e.IP}}
	q.decidedLocked(r, NotMe, by)
	p := q.people[key]
	if p == nil {
		p = &person{}
		q.people[key] = p
	}
	p.last = now
	q.countLocked(r, p, NotMe, by, now)
	return e, nil
}

// sweep reports the windows that ended.
func (q *Queue) sweep() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.sweepLocked(q.o.Now())
	}
}

// sweepWindowsLocked closes the windows whose time ended and forgets old
// sign-ins.
func (q *Queue) sweepWindowsLocked(now time.Time) {
	for _, w := range q.windows {
		if !now.Before(w.Until) {
			q.closeLocked(w, EndExpired)
		}
	}
	for key, list := range q.entries {
		list = slices.DeleteFunc(list, func(e Entry) bool { return now.Sub(e.At) >= EntryMemory })
		q.entries[key] = list
		if len(list) == 0 {
			delete(q.entries, key)
		}
	}
}

func (q *Queue) closeLocked(w *window, reason string) {
	w.timer.Stop()
	delete(q.windows, spot{w.Key, w.Profile})
	q.windowEventLocked(events.ApprovalWindowClosed, w, map[string]any{"reason": reason})
}

func (q *Queue) windowEventLocked(kind string, w *window, data map[string]any) {
	q.o.Events.Emit(events.Event{Event: kind, Level: events.LevelLow, Account: w.Account, Profile: w.Profile, Data: data})
}

// stopWindowsLocked ends the windows with the core.
func (q *Queue) stopWindowsLocked() {
	for _, w := range q.windows {
		w.timer.Stop()
	}
	maps.DeleteFunc(q.windows, func(spot, *window) bool { return true })
}

// newID returns the identifier of a request or a listed sign-in.
func (q *Queue) newID() (string, error) {
	b := make([]byte, idBytes)
	if _, err := io.ReadFull(q.o.Rand, b); err != nil {
		return "", fmt.Errorf("approve: %w", err)
	}
	return hex.EncodeToString(b), nil
}
