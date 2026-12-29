package upstream

// This file: how long the servers of the upstreams take to answer one
// request of a bind. A refusal is answered as if it had made every request a
// refusal may take (SPEC §3.4), so the time of one has to be known before
// anybody signs in and has to stay when the settings are read again.

import (
	"sync"
	"time"
)

// Times keeps the time of one request per server. One is shared by the
// upstreams of a core, before and after a reload; the zero value is ready.
type Times struct {
	mu sync.Mutex
	m  map[string]*requestTimes
}

// of returns the times of a server of an upstream, new ones the first time.
func (t *Times) of(upstream, server string) *requestTimes {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := upstream + "\x00" + server
	r := t.m[key]
	if r == nil {
		r = &requestTimes{}
		if t.m == nil {
			t.m = map[string]*requestTimes{}
		}
		t.m[key] = r
	}
	return r
}

// requestTimes are the last requests of binds of people to one server: the
// checks of their passwords, and the searches for their names apart. A name
// nobody has costs searches alone, so many of them must not hide how long a
// check of a password takes, nor the other way round.
type requestTimes struct {
	mu              sync.Mutex
	binds, searches lastTimes
	// checked is the longest request of the last health check, the connection
	// it opens left out: it tells the time until somebody signs in.
	checked time.Duration
}

// lastTimes are the times of the last requests of one kind.
type lastTimes struct {
	last    [latencyWindow]time.Duration
	n, next int
}

func (l *lastTimes) add(d time.Duration) {
	l.last[l.next] = d
	l.next = (l.next + 1) % latencyWindow
	l.n = min(l.n+1, latencyWindow)
}

func (l *lastTimes) p95() time.Duration {
	_, p95 := percentilesOf(l.last[:l.n])
	return p95
}

// asked records the time of a check of a password.
func (r *requestTimes) asked(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.binds.add(d)
}

// searched records the time of a search of a bind.
func (r *requestTimes) searched(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.searches.add(d)
}

// check records the longest request of a health check.
func (r *requestTimes) check(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checked = d
}

// usual is how long one request takes at most, as a rule: p95 of the last
// ones of the slower kind.
func (r *requestTimes) usual() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	bind := r.checked
	if r.binds.n > 0 {
		bind = r.binds.p95()
	}
	return max(bind, r.searches.p95())
}

// RequestTime is how long the server that answers the requests, the first
// one that is up, takes to answer one request of a bind. Right after a reload
// no server is up yet: the first one tells what it took before.
func (u *Upstream) RequestTime() time.Duration {
	for _, s := range u.servers {
		if s.getState() == StateUp {
			return s.times.usual()
		}
	}
	return u.servers[0].times.usual()
}
