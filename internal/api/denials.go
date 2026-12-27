package api

// This file: the refusals of the API as events (SPEC §43.9). Refusals of one
// kind from one address within a minute are one event with their number: a
// flood of them does not fill the log.

import (
	"log/slog"
	"sync"
	"time"

	"aldap/internal/events"
)

// Reasons of the event api_denied.
const (
	// DeniedUnauthorized: no token or an unknown one.
	DeniedUnauthorized = "unauthorized"
	// DeniedSource: the token is not allowed from the address.
	DeniedSource = "forbidden_source"
	// DeniedScope: the token does not have the right the call needs.
	DeniedScope = "insufficient_scope"
	// DeniedIPCOnly: the call is served on the IPC socket only.
	DeniedIPCOnly = "ipc_only"
	// DeniedSystemOnly: only the token of a trusted system makes the call.
	DeniedSystemOnly = "system_only"
	// DeniedRate: too many requests from the address.
	DeniedRate = "rate_limited"
	// DeniedClosed: the settings of the token do not say where its holder
	// keeps the data of people, so it gets none (SPEC §47.5).
	DeniedClosed = "recipient_closed"
	// DeniedWebRole: the token of a web container of the other role.
	DeniedWebRole = "wrong_role"
)

const (
	// denialWindow is how long refusals of one kind are counted into one
	// event.
	denialWindow = time.Minute
	// maxDenials bounds the counted kinds; the rest is counted by the reason
	// alone, without the address.
	maxDenials = 1024
	// maxMethod bounds the method in the event: a client may send any word.
	maxMethod = 16
)

// Denial is one refused call. Path is the path of the route, not of the
// call: that one may name a person. Token is the name of the token, "" for
// none and for an unknown one: a value nobody configured is never shown.
type Denial struct {
	Reason, Method, Path, Token, IP string
}

type denialKey struct {
	source, reason, token string
}

// denialCount is an event in the making: the first call and how many there
// were.
type denialCount struct {
	Denial
	since time.Time
	n     int
	end   *time.Timer
}

// Denials counts the refused calls and sends the events.
type Denials struct {
	ev  events.Sink
	log *slog.Logger
	now func() time.Time
	// every is denialWindow; tests shorten it.
	every time.Duration

	mu sync.Mutex
	m  map[denialKey]*denialCount
}

// NewDenials returns an empty count.
func NewDenials(ev events.Sink, log *slog.Logger, now func() time.Time) *Denials {
	return &Denials{ev: ev, log: log, now: now, every: denialWindow, m: map[denialKey]*denialCount{}}
}

// Add counts a refused call. The first of its kind goes to the log at once,
// the event of the kind when its minute ends.
func (d *Denials) Add(c Denial) {
	c.Method = c.Method[:min(len(c.Method), maxMethod)]
	key := denialKey{source: bucketKey(c.IP), reason: c.Reason, token: c.Token}
	d.mu.Lock()
	defer d.mu.Unlock()
	if have := d.m[key]; have != nil {
		have.n++
		return
	}
	if len(d.m) >= maxDenials {
		key, c = denialKey{reason: c.Reason}, Denial{Reason: c.Reason, Method: c.Method, Path: c.Path}
		if have := d.m[key]; have != nil {
			have.n++
			return
		}
	}
	d.log.Warn("api call refused", "reason", c.Reason, "client_ip", c.IP, "token_name", c.Token, "method", c.Method, "path", c.Path)
	n := &denialCount{Denial: c, since: d.now(), n: 1}
	n.end = time.AfterFunc(d.every, func() { d.finish(key, n) })
	d.m[key] = n
}

// finish sends the event of a kind whose minute ended.
func (d *Denials) finish(key denialKey, n *denialCount) {
	d.mu.Lock()
	if d.m[key] != n {
		d.mu.Unlock()
		return // Flush was faster
	}
	delete(d.m, key)
	d.mu.Unlock()
	d.send(n)
}

// Flush sends the events of every kind counted so far: at the end of the
// process.
func (d *Denials) Flush() {
	d.mu.Lock()
	all := d.m
	d.m = map[denialKey]*denialCount{}
	d.mu.Unlock()
	for _, n := range all {
		n.end.Stop()
		d.send(n)
	}
}

func (d *Denials) send(n *denialCount) {
	data := map[string]any{"reason": n.Reason, "method": n.Method, "path": n.Path, "count": n.n, "since": n.since.UTC().Format(time.RFC3339)}
	if n.Token != "" {
		data["token_name"] = n.Token
	}
	d.ev.Emit(events.Event{Event: events.APIDenied, Level: events.LevelMedium, ClientIP: n.IP, Data: data})
}
