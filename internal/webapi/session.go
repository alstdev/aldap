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

// errStale refuses a session whose sign-in was overtaken: the sessions of
// the account were ended while it was being checked, or the session it
// continues has ended.
var errStale = errors.New("webapi: the sign-in is out of date")

// maxEnded bounds the record of ended accounts (sessions.ended).
const maxEnded = 100000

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
	// step is what a session of the user page waits for ("" = signed in).
	step string
	// required marks a password that must be changed: after the code the
	// session waits for a new one.
	required bool
	// cause is why a new password is due (CauseExpired, CauseAdmin,
	// CauseBreached; SPEC §31.9), "" for one that breaks the policy: the
	// page says why.
	cause string
	// next is the step after StepNotice ("" = signed in).
	next string
	// then is the step after StepTOTP besides required (UserSignIn.Then).
	then string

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
	// seq counts the calls of endAccount; ended holds its value at the
	// last one of each account, and floor the value below which a mark
	// is too old to compare.
	seq, floor uint64
	ended      map[string]uint64
}

func newSessions(r io.Reader, timeouts func(app string) (idle, full time.Duration)) *sessions {
	return &sessions{rand: r, timeouts: timeouts, m: map[[sha256.Size]byte]*session{}, ended: map[string]uint64{}}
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
// sessions of the account beyond maxSessionsPerAccount end; the sessions
// of an unfinished sign-in (with a step) are counted apart, so they never
// push a signed-in session out.
func (t *sessions) create(s *session, now time.Time) (id, csrf string, err error) {
	return t.open(s, now, nil)
}

// mark returns the point in the order of endAccount calls a sign-in
// starts at (createSince).
func (t *sessions) mark() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seq
}

// createSince is create for a sign-in that started at mark: when the
// sessions of the account were ended since (its password changed while
// the old one was being checked) nothing is created and the error is
// errStale.
func (t *sessions) createSince(s *session, now time.Time, mark uint64) (id, csrf string, err error) {
	return t.open(s, now, func() bool { return mark >= t.floor && t.ended[s.key] <= mark })
}

// replace is create for the next step of a sign-in: the session old ends.
// When it has ended already nothing is created and the error is errStale.
func (t *sessions) replace(old [sha256.Size]byte, s *session, now time.Time) (id, csrf string, err error) {
	return t.open(s, now, func() bool {
		_, ok := t.m[old]
		delete(t.m, old)
		return ok
	})
}

// endAccount ends every session of a directory account, in every
// application, and records it for createSince.
func (t *sessions) endAccount(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordEndLocked(key)
	for k, s := range t.m {
		if s.kind != KindEmergency && s.key == key {
			delete(t.m, k)
		}
	}
}

// endEmergency ends every session of the emergency administrator and
// records it for createSince, so a sign-in checked against replaced
// secrets opens nothing. It returns the number of sessions ended.
func (t *sessions) endEmergency() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordEndLocked(KindEmergency)
	n := 0
	for k, s := range t.m {
		if s.kind == KindEmergency {
			delete(t.m, k)
			n++
		}
	}
	return n
}

// recordEndLocked records an end of the sessions of key for createSince.
func (t *sessions) recordEndLocked(key string) {
	t.seq++
	if len(t.ended) >= maxEnded {
		t.ended, t.floor = map[string]uint64{}, t.seq
	}
	t.ended[key] = t.seq
}

// open stores s unless current, called with the lock held, refuses.
func (t *sessions) open(s *session, now time.Time, current func() bool) (id, csrf string, err error) {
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
	if current != nil && !current() {
		return "", "", errStale
	}
	if len(t.m) >= maxSessions {
		t.sweepLocked(now)
		if len(t.m) >= maxSessions {
			return "", "", errSessionsFull
		}
	}
	staged := s.step != ""
	for t.countLocked(s.app, s.key, staged) >= maxSessionsPerAccount {
		t.dropOldestLocked(s.app, s.key, staged)
	}
	t.m[sha256.Sum256([]byte(id))] = s
	return id, csrf, nil
}

func (t *sessions) countLocked(app, key string, staged bool) int {
	n := 0
	for _, s := range t.m {
		if s.app == app && s.key == key && (s.step != "") == staged {
			n++
		}
	}
	return n
}

func (t *sessions) dropOldestLocked(app, key string, staged bool) {
	var oldest [sha256.Size]byte
	var at time.Time
	found := false
	for k, s := range t.m {
		if s.app == app && s.key == key && (s.step != "") == staged && (!found || s.created.Before(at)) {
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

// setStep moves a session of the user page to its next step once the
// notice is read.
func (t *sessions) setStep(k [sha256.Size]byte, step string) {
	t.mu.Lock()
	if s, ok := t.m[k]; ok {
		s.step, s.next = step, ""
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
