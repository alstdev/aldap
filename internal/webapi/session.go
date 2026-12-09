package webapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"time"
)

// Sizes of the session secrets (SPEC §20.2: 256 random bits).
const (
	sessionIDBytes = 32
	csrfBytes      = 32
)

// Bounds of the session table: the sessions live in memory, so their
// number is capped for the process and for one account.
const (
	maxSessions           = 10000
	maxSessionsPerAccount = 8
)

// Kinds of a signed-in account (the kind of web_login_ok).
const (
	KindEmergency = "emergency"
	KindDirectory = "directory"
	KindUser      = "user"
)

// errSessionsFull refuses a new session when the table is full of live ones.
var errSessionsFull = errors.New("webapi: too many sessions")

// session is one signed-in browser. The identifier and the CSRF token are
// kept as hashes: a copy of the table does not open a session.
type session struct {
	app     string
	kind    string
	account string
	// key identifies the account across names (the account key of the
	// directory copy; the name for the emergency administrator).
	key  string
	role string
	ip   string

	created  time.Time
	seen     time.Time
	verified time.Time
	csrf     [sha256.Size]byte
}

type sessions struct {
	rand io.Reader
	// timeouts returns the idle and the full lifetime of the sessions of
	// an application; they follow the configuration across reloads.
	timeouts func(app string) (idle, full time.Duration)

	mu sync.Mutex
	m  map[[sha256.Size]byte]*session
}

func newSessions(r io.Reader, timeouts func(app string) (idle, full time.Duration)) *sessions {
	return &sessions{rand: r, timeouts: timeouts, m: map[[sha256.Size]byte]*session{}}
}

// token returns n random bytes in the URL-safe text form.
func (t *sessions) token(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(t.rand, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// create stores s and returns its identifier and CSRF token. The oldest
// sessions of the account beyond maxSessionsPerAccount end.
func (t *sessions) create(s *session, now time.Time) (id, csrf string, err error) {
	if id, err = t.token(sessionIDBytes); err != nil {
		return "", "", err
	}
	if csrf, err = t.token(csrfBytes); err != nil {
		return "", "", err
	}
	s.created, s.seen, s.verified = now, now, now
	s.csrf = sha256.Sum256([]byte(csrf))
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.m) >= maxSessions {
		t.sweepLocked(now)
		if len(t.m) >= maxSessions {
			return "", "", errSessionsFull
		}
	}
	for t.countLocked(s.app, s.key) >= maxSessionsPerAccount {
		t.dropOldestLocked(s.app, s.key)
	}
	t.m[sha256.Sum256([]byte(id))] = s
	return id, csrf, nil
}

func (t *sessions) countLocked(app, key string) int {
	n := 0
	for _, s := range t.m {
		if s.app == app && s.key == key {
			n++
		}
	}
	return n
}

func (t *sessions) dropOldestLocked(app, key string) {
	var oldest [sha256.Size]byte
	var at time.Time
	found := false
	for k, s := range t.m {
		if s.app == app && s.key == key && (!found || s.created.Before(at)) {
			oldest, at, found = k, s.created, true
		}
	}
	if found {
		delete(t.m, oldest)
	}
}

func (t *sessions) expired(s *session, now time.Time) bool {
	idle, full := t.timeouts(s.app)
	return now.Sub(s.seen) >= idle || now.Sub(s.created) >= full
}

// expiry returns when the session ends if no further call is made.
func (t *sessions) expiry(s *session) time.Time {
	idle, full := t.timeouts(s.app)
	if byIdle, byFull := s.seen.Add(idle), s.created.Add(full); byIdle.Before(byFull) {
		return byIdle
	} else {
		return byFull
	}
}

// get returns a copy of the live session of id for app and marks it seen.
func (t *sessions) get(app, id string, now time.Time) (session, [sha256.Size]byte, bool) {
	k := sha256.Sum256([]byte(id))
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[k]
	if !ok || id == "" {
		return session{}, k, false
	}
	if t.expired(s, now) {
		delete(t.m, k)
		return session{}, k, false
	}
	if s.app != app {
		return session{}, k, false
	}
	s.seen = now
	return *s, k, true
}

// csrfOK compares the presented CSRF token with the one of the session.
func (s *session) csrfOK(presented string) bool {
	if presented == "" {
		return false
	}
	sum := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(sum[:], s.csrf[:]) == 1
}

// markVerified records a fresh 2FA check of the session.
func (t *sessions) markVerified(k [sha256.Size]byte, now time.Time) {
	t.mu.Lock()
	if s, ok := t.m[k]; ok {
		s.verified = now
	}
	t.mu.Unlock()
}

// setRole records the role an administrator has now.
func (t *sessions) setRole(k [sha256.Size]byte, role string) {
	t.mu.Lock()
	if s, ok := t.m[k]; ok {
		s.role = role
	}
	t.mu.Unlock()
}

func (t *sessions) end(k [sha256.Size]byte) {
	t.mu.Lock()
	delete(t.m, k)
	t.mu.Unlock()
}

// endWhere ends every session match accepts and returns their number.
func (t *sessions) endWhere(match func(*session) bool) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for k, s := range t.m {
		if match(s) {
			delete(t.m, k)
			n++
		}
	}
	return n
}

func (t *sessions) sweep(now time.Time) {
	t.mu.Lock()
	t.sweepLocked(now)
	t.mu.Unlock()
}

func (t *sessions) sweepLocked(now time.Time) {
	for k, s := range t.m {
		if t.expired(s, now) {
			delete(t.m, k)
		}
	}
}

func (t *sessions) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}
