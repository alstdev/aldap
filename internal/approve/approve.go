// Package approve keeps the requests of people to confirm their own
// sign-ins to applications (SPEC §36). A bind whose password was right
// opens a request and waits; the person answers it, the term ends, the
// client leaves or an administrator cancels it, and every request gets
// exactly one answer. Where sign-in is opened ahead, nothing waits: the
// person opens a window and binds get in while it lasts (windows.go). All
// of it lives in memory: a restart refuses the binds that wait and closes
// the windows.
package approve

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"aldap/internal/events"
)

// Decision is the end of a request (approval_decided data.decision).
type Decision string

// Decisions.
const (
	Approved Decision = "approved"
	Denied   Decision = "denied"
	// NotMe is a denial with an alarm: the person did not sign in.
	NotMe   Decision = "not_me"
	Timeout Decision = "timeout"
	// Canceled: the client closed the connection, an administrator
	// canceled the request or the core stops.
	Canceled Decision = "canceled"
	// Busy and Paused refuse a bind without a request: too many wait, or
	// the approvals of the account are paused.
	Busy   Decision = "busy"
	Paused Decision = "paused"
)

// Who answers a request (approval_decided data.by).
const (
	ByPortal = "portal"
	ByAdmin  = "admin"
	// ByAPI and the name of a token is a trusted system.
	ByAPI = "api:"
	// byCore is a request the core ended itself; the event does not name
	// it.
	byCore = "core"
)

// Causes of a pause (approval_paused data.cause).
const (
	CauseUnanswered = "unanswered"
	CauseDenied     = "denied"
)

// Bounds of SPEC §36.1 and §36.2.
const (
	// MaxPerAccount is how many requests of an account wait at a time.
	MaxPerAccount = 3
	// MaxWaiting is how many requests wait in the whole core.
	MaxWaiting = 128
	// RepeatFor is how long an approval covers the same account,
	// application and client address.
	RepeatFor = 30 * time.Second
	// idBytes is the size of the identifier of a request; it is written in
	// hex, so it is a plain word in an address, a command and a page.
	idBytes = 16
	// runMemory is how long an unfinished run of an account is kept.
	runMemory = 24 * time.Hour
)

// ErrGone refuses an answer to a request that does not wait: unknown,
// answered, expired or of another account. All look the same.
var ErrGone = errors.New("approve: no such request waits")

// ErrChannel refuses an answer from a channel the application does not
// take answers from.
var ErrChannel = errors.New("approve: the application takes no answers from this channel")

// Settings are [approve].
type Settings struct {
	// UnansweredLimit and DeniedLimit are the runs of requests without an
	// answer and of denials that pause an account for Pause.
	UnansweredLimit, DeniedLimit int
	Pause                        time.Duration
}

// Options wire a Queue.
type Options struct {
	Events events.Sink
	Now    func() time.Time
	// Rand is the source of the identifiers (nil = crypto/rand).
	Rand io.Reader
}

// Ask describes a bind whose password was right.
type Ask struct {
	// Key identifies the account across names, Account is its name.
	Key, Account string
	Profile, IP  string
	// Conn is the connection of the client, for the events.
	Conn string
	// By lists the channels the application takes an answer from.
	By []string
	// Timeout is the term of the request.
	Timeout time.Duration
}

// Request is a request that waits.
type Request struct {
	ID           string
	Key, Account string
	Profile, IP  string
	By           []string
	At, Until    time.Time
}

// Queue holds the requests that wait.
type Queue struct {
	o Options

	mu     sync.Mutex
	set    Settings
	closed bool
	reqs   map[string]*Waiting
	people map[string]*person
	// passes are the ends of the 30 seconds after an approval.
	passes map[pass]time.Time
	// windows are the sign-ins people opened ahead, entries what they are
	// shown of the sign-ins to such applications, oldest first.
	windows map[spot]*window
	entries map[string][]Entry
	// changed is closed when a request appears or ends.
	changed chan struct{}
}

// pass is what an approval covers.
type pass struct{ key, profile, ip string }

// person is the run of an account: how many of its requests wait, how many
// in a row got no answer and how many were denied since the last approval.
type person struct {
	waiting, unanswered, denied int
	paused                      time.Time
	cause                       string
	last                        time.Time
}

// New returns an empty queue.
func New(o Options) *Queue {
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	return &Queue{o: o, reqs: map[string]*Waiting{}, people: map[string]*person{}, passes: map[pass]time.Time{},
		windows: map[spot]*window{}, entries: map[string][]Entry{}, changed: make(chan struct{})}
}

// Changed returns a channel that is closed when the list of the requests
// that wait changes next. A caller takes it before it reads the list.
func (q *Queue) Changed() <-chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.changed
}

func (q *Queue) changeLocked() {
	close(q.changed)
	q.changed = make(chan struct{})
}

// Configure sets the limits; the requests that wait stay.
func (q *Queue) Configure(s Settings) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.set = s
}

// Waiting is a request a bind waits on.
type Waiting struct {
	Request
	q    *Queue
	conn string
	done chan Decision
	// over is set with the decision; q.mu guards it.
	over bool
}

// Open decides on a bind whose password was right. A nil *Waiting comes
// with a final decision: Approved within the 30 seconds after an approval
// of the same account, application and address, Paused, Busy, or Canceled
// while the core stops. Otherwise the caller waits with Wait.
func (q *Queue) Open(a Ask) (*Waiting, Decision, error) {
	id, err := q.newID()
	if err != nil {
		return nil, Canceled, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return nil, Canceled, nil
	}
	now := q.o.Now()
	q.sweepLocked(now)
	if until, ok := q.passes[pass{a.Key, a.Profile, a.IP}]; ok && now.Before(until) {
		return nil, Approved, nil
	}
	p := q.people[a.Key]
	if p == nil {
		p = &person{}
		q.people[a.Key] = p
	}
	p.last = now
	switch {
	case now.Before(p.paused):
		return nil, Paused, nil
	case p.waiting >= MaxPerAccount || len(q.reqs) >= MaxWaiting:
		return nil, Busy, nil
	}
	w := &Waiting{q: q, conn: a.Conn, done: make(chan Decision, 1), Request: Request{ID: id, Key: a.Key, Account: a.Account,
		Profile: a.Profile, IP: a.IP, By: slices.Clone(a.By), At: now, Until: now.Add(a.Timeout)}}
	q.reqs[w.ID] = w
	p.waiting++
	q.changeLocked()
	// The sink only queues the event, so it is called with the lock held:
	// the request is reported before its answer.
	q.emitLocked(events.ApprovalRequested, events.LevelLow, w, nil)
	return w, "", nil
}

// Wait blocks until the request is answered, its term ends or ctx does. A
// ctx that ended with a cause of its own (context.Cause) is a client that
// left; one that was only canceled is the core that ends the connection.
func (w *Waiting) Wait(ctx context.Context) Decision {
	t := time.NewTimer(w.Until.Sub(w.q.o.Now()))
	defer t.Stop()
	select {
	case d := <-w.done:
		return d
	case <-t.C:
		w.q.finish(w, Timeout, "")
	case <-ctx.Done():
		by := byCore
		if !errors.Is(context.Cause(ctx), context.Canceled) {
			by = ""
		}
		w.q.finish(w, Canceled, by)
	}
	// An answer that came first stands.
	return <-w.done
}

// decisionLevels are the levels of approval_decided; low for the others.
var decisionLevels = map[Decision]string{Denied: events.LevelMedium, NotMe: events.LevelHigh}

// finish ends w unless it has an answer.
func (q *Queue) finish(w *Waiting, d Decision, by string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.finishLocked(w, d, by)
}

// finishLocked is finish with the lock held.
func (q *Queue) finishLocked(w *Waiting, d Decision, by string) {
	if w.over {
		return
	}
	w.over = true
	delete(q.reqs, w.ID)
	q.changeLocked()
	now := q.o.Now()
	p := q.people[w.Key]
	if p == nil {
		p = &person{waiting: 1}
		q.people[w.Key] = p
	}
	p.waiting--
	p.last = now
	q.decidedLocked(w, d, by)
	q.countLocked(w, p, d, by, now)
	w.done <- d
}

// decidedLocked reports the decision about w.
func (q *Queue) decidedLocked(w *Waiting, d Decision, by string) {
	data := map[string]any{"decision": string(d)}
	if by != "" && by != byCore {
		data["by"] = by
	}
	level, ok := decisionLevels[d]
	if !ok {
		level = events.LevelLow
	}
	q.emitLocked(events.ApprovalDecided, level, w, data)
}

// countLocked follows the runs of the account: an approval ends both, a
// denial ends the run without an answer. A request the client left counts
// as one without an answer, or a client could raise requests without end;
// one an administrator canceled or that ended with the core does not.
func (q *Queue) countLocked(w *Waiting, p *person, d Decision, by string, now time.Time) {
	switch {
	case d == Approved:
		p.unanswered, p.denied = 0, 0
		q.passes[pass{w.Key, w.Profile, w.IP}] = now.Add(RepeatFor)
	case d == Denied, d == NotMe:
		p.unanswered = 0
		p.denied++
		q.dropPassesLocked(w.Key)
		if q.set.DeniedLimit > 0 && p.denied >= q.set.DeniedLimit {
			q.pauseLocked(w, p, CauseDenied, now)
		}
	case d == Timeout, d == Canceled && by == "":
		p.unanswered++
		if q.set.UnansweredLimit > 0 && p.unanswered >= q.set.UnansweredLimit {
			q.pauseLocked(w, p, CauseUnanswered, now)
		}
	}
}

// pauseLocked stops the approvals of the account; the runs start again
// after the pause. A pause in force is not made longer by the requests
// that waited when it began.
func (q *Queue) pauseLocked(w *Waiting, p *person, cause string, now time.Time) {
	p.unanswered, p.denied = 0, 0
	q.dropPassesLocked(w.Key)
	if now.Before(p.paused) || q.set.Pause <= 0 {
		return
	}
	p.paused, p.cause = now.Add(q.set.Pause), cause
	q.o.Events.Emit(events.Event{Event: events.ApprovalPaused, Level: events.LevelHigh, Account: w.Account,
		Data: map[string]any{"until": p.paused.UTC().Format(time.RFC3339), "cause": cause}})
}

func (q *Queue) dropPassesLocked(key string) {
	for k := range q.passes {
		if k.key == key {
			delete(q.passes, k)
		}
	}
}

func (q *Queue) emitLocked(kind, level string, w *Waiting, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["id"] = w.ID
	q.o.Events.Emit(events.Event{Event: kind, Level: level, Profile: w.Profile, ConnID: w.conn, ClientIP: w.IP, Account: w.Account, Data: data})
}

// sweepLocked forgets what no longer matters.
func (q *Queue) sweepLocked(now time.Time) {
	for k, until := range q.passes {
		if !now.Before(until) {
			delete(q.passes, k)
		}
	}
	for k, p := range q.people {
		if p.waiting == 0 && !now.Before(p.paused) && (p.unanswered+p.denied == 0 || now.Sub(p.last) >= runMemory) {
			delete(q.people, k)
		}
	}
	q.sweepWindowsLocked(now)
}

// List returns the requests of the account key that wait, oldest first.
func (q *Queue) List(key string) []Request {
	return q.list(func(r *Request) bool { return r.Key == key })
}

// All returns every request that waits, oldest first.
func (q *Queue) All() []Request { return q.list(func(*Request) bool { return true }) }

func (q *Queue) list(keep func(*Request) bool) []Request {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.o.Now()
	var out []Request
	for _, w := range q.reqs {
		if now.Before(w.Until) && keep(&w.Request) {
			out = append(out, w.Request)
		}
	}
	slices.SortFunc(out, func(a, b Request) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.ID, b.ID)) })
	return out
}

// Get returns the request id while it waits.
func (q *Queue) Get(id string) (Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.reqs[id]
	if w == nil || !q.o.Now().Before(w.Until) {
		return Request{}, ErrGone
	}
	return w.Request, nil
}

// PausedUntil returns the end of the pause of the account key and its
// cause; the zero time for none.
func (q *Queue) PausedUntil(key string) (time.Time, string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if p := q.people[key]; p != nil && q.o.Now().Before(p.paused) {
		return p.paused, p.cause
	}
	return time.Time{}, ""
}

// Decide answers the request id for the person of the account key: d is
// Approved, Denied or NotMe, by the channel the answer came from. ErrGone:
// no such request of that account waits.
func (q *Queue) Decide(id, key string, d Decision, by string) (Request, error) {
	if d != Approved && d != Denied && d != NotMe {
		return Request{}, fmt.Errorf("approve: %q is not an answer of a person", d)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.reqs[id]
	switch {
	case w == nil || w.Key != key || !q.o.Now().Before(w.Until):
		return Request{}, ErrGone
	case !slices.Contains(w.By, by):
		return Request{}, ErrChannel
	}
	q.finishLocked(w, d, by)
	return w.Request, nil
}

// Cancel ends the request id for an administrator: the sign-in is refused.
// An administrator never approves for a person (SPEC §36.3).
func (q *Queue) Cancel(id string) (Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	w := q.reqs[id]
	if w == nil || !q.o.Now().Before(w.Until) {
		return Request{}, ErrGone
	}
	q.finishLocked(w, Canceled, ByAdmin)
	return w.Request, nil
}

// Close ends every request; later ones are refused.
func (q *Queue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	for _, w := range q.reqs {
		q.finishLocked(w, Canceled, byCore)
	}
	q.stopWindowsLocked()
}
