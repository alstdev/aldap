package upstream

import (
	"sort"
	"sync"
	"time"

	"aldap/internal/config"
)

// State of one server (SPEC §5.2).
type State uint8

// Server states. StateRefused: the server answers, but refuses the bind
// of the service account (SPEC §32.4).
const (
	StateUnknown State = iota
	StateUp
	StateDown
	StateRefused
)

// String returns unknown, up, down or refused.
func (s State) String() string {
	switch s {
	case StateUp:
		return "up"
	case StateDown:
		return "down"
	case StateRefused:
		return "refused"
	default:
		return "unknown"
	}
}

// MarshalText renders the state for JSON/TOML.
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

const latencyWindow = 128

// server holds the runtime state of one upstream server.
type server struct {
	url   ServerURL
	index int

	mu         sync.Mutex
	state      State
	okStreak   int
	failStreak int
	lastErr    string
	lastErrAt  time.Time
	// cause is why the server is down or refused; nil while it is up.
	cause      *Cause
	lastCheck  time.Time
	lastChange time.Time
	lat        [latencyWindow]time.Duration
	latN       int
	latPos     int
	// since is the epoch of the last refusal of the server or of the last
	// Resume; guarded by Upstream.refusals.
	since uint64

	times *requestTimes // of the requests of binds

	svc  *pool // service-bound connections for searches
	bind *pool // bind-only connections for user binds
	kick chan struct{}
}

// ServerStatus is a snapshot for /v1/upstreams and aldapctl.
type ServerStatus struct {
	URL             string    `json:"url"`
	State           State     `json:"state"`
	ConsecutiveOK   int       `json:"consecutive_ok"`
	ConsecutiveFail int       `json:"consecutive_fail"`
	LastError       string    `json:"last_error,omitempty"`
	LastErrorAt     time.Time `json:"last_error_at,omitempty"`
	LastCheck       time.Time `json:"last_check,omitempty"`
	LastChange      time.Time `json:"last_change,omitempty"`
	// Cause tells why the server is down or refused (SPEC §32.4).
	Cause *Cause `json:"cause,omitempty"`
	// Suspended: the binds of the service account of the upstream are
	// stopped after a refusal of its credentials.
	Suspended bool `json:"suspended,omitempty"`
	// KeyExchange is the key exchange group of the last TLS handshake
	// with the server (metrics.KeyExchangeName); empty before one.
	KeyExchange string        `json:"key_exchange,omitempty"`
	P50         time.Duration `json:"p50"`
	P95         time.Duration `json:"p95"`
	IdleConns   int           `json:"idle_conns"`
	ActiveConns int           `json:"active_conns"`
}

// transition describes a state change produced by record.
type transition struct {
	from, to    State
	consecutive int
	reason      string
	cause       Cause
}

// record applies one observation and returns the transition, if any.
// Unknown and refused become up on the first success, unknown becomes
// down after fail_threshold failures; down becomes up after
// recover_threshold successes; up becomes down after fail_threshold
// failures. A refused server stays refused until a success: a failure
// without an answer does not lift the refusal (SPEC §32.4).
func (s *server) record(ok bool, err error, d time.Duration, f config.Failover, now time.Time) (transition, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCheck = now
	if d > 0 {
		s.lat[s.latPos] = d
		s.latPos = (s.latPos + 1) % latencyWindow
		if s.latN < latencyWindow {
			s.latN++
		}
	}
	from := s.state
	if ok {
		s.okStreak++
		s.failStreak = 0
		if s.state == StateUp {
			return transition{}, false
		}
		if s.state == StateUnknown || s.state == StateRefused || s.okStreak >= f.RecoverThreshold {
			s.state = StateUp
			s.lastChange = now
			s.cause = nil
			return transition{from: from, to: StateUp, consecutive: s.okStreak}, true
		}
		return transition{}, false
	}
	s.failStreak++
	s.okStreak = 0
	if s.state == StateRefused {
		if err != nil {
			s.lastErr, s.lastErrAt = err.Error(), now
		}
		return transition{}, false
	}
	c := classify(err)
	if err != nil {
		s.lastErr, s.lastErrAt = err.Error(), now
		s.cause = &c
	}
	if s.state != StateDown && s.failStreak >= f.FailThreshold {
		s.state = StateDown
		s.lastChange = now
		return transition{from: from, to: StateDown, consecutive: s.failStreak, reason: s.lastErr, cause: c}, true
	}
	return transition{}, false
}

// refuse records a refusal of the bind of the service account: the server
// is refused at once, whatever fail_threshold says, for the directory
// answered (SPEC §32.4).
func (s *server) refuse(c Cause, err error, now time.Time) (transition, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCheck = now
	s.failStreak++
	s.okStreak = 0
	s.lastErr, s.lastErrAt = err.Error(), now
	s.cause = &c
	if s.state == StateRefused {
		return transition{}, false
	}
	from := s.state
	s.state = StateRefused
	s.lastChange = now
	return transition{from: from, to: StateRefused, consecutive: s.failStreak, reason: s.lastErr, cause: c}, true
}

// clearRefusal makes a refused server unknown again, so the next check
// or request binds the service account anew; it reports whether the
// server was refused.
func (s *server) clearRefusal(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateRefused {
		return false
	}
	s.state, s.cause, s.lastChange = StateUnknown, nil, now
	s.okStreak, s.failStreak = 0, 0
	return true
}

// refusal returns the server address and the cause while it is refused.
func (s *server) refusal() (string, Cause, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateRefused || s.cause == nil {
		return "", Cause{}, false
	}
	return s.url.String(), *s.cause, true
}

func (s *server) getState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// percentiles returns p50 and p95 of the latency window.
func (s *server) percentiles() (p50, p95 time.Duration) { return percentilesOf(s.lat[:s.latN]) }

// percentilesOf returns p50 and p95 of durations.
func percentilesOf(window []time.Duration) (p50, p95 time.Duration) {
	if len(window) == 0 {
		return 0, 0
	}
	vals := make([]time.Duration, len(window))
	copy(vals, window)
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	idx := func(p float64) int {
		i := int(float64(len(vals)-1) * p)
		return i
	}
	return vals[idx(0.5)], vals[idx(0.95)]
}

func (s *server) status() ServerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	p50, p95 := s.percentiles()
	st := ServerStatus{
		URL: s.url.String(), State: s.state, ConsecutiveOK: s.okStreak, ConsecutiveFail: s.failStreak,
		LastError: s.lastErr, LastErrorAt: s.lastErrAt, LastCheck: s.lastCheck, LastChange: s.lastChange, P50: p50, P95: p95,
	}
	if s.cause != nil && s.state != StateUp {
		c := *s.cause
		st.Cause = &c
	}
	if s.svc != nil {
		i, a := s.svc.stats()
		st.IdleConns, st.ActiveConns = i, a
	}
	if s.bind != nil {
		i, a := s.bind.stats()
		st.IdleConns += i
		st.ActiveConns += a
	}
	return st
}

// requestCheck asks the health loop to re-check the server now.
func (s *server) requestCheck() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}
