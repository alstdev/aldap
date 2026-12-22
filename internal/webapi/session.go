package webapi

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"
)

// tokenBytes is the size of every session secret: the identifier, the
// CSRF token and the challenge of the key (SPEC §20.2: 256 random bits).
const tokenBytes = 32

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
	// dirPassword marks a session the password of the directory and a 2FA
	// code opened (UserSignIn.DirectoryPassword).
	dirPassword bool

	created  time.Time
	seen     time.Time
	verified time.Time
	csrf     [sha256.Size]byte

	// The protection of a console session (SPEC §33.7); zero for a
	// session of the user page. bound is the network of the address at
	// sign-in: the address itself, an IPv6 address as its /64.
	bound netip.Prefix
	// pub is the key the browser created at sign-in; keyID its thumbprint,
	// by which the page finds the private half.
	pub   *ecdsa.PublicKey
	keyID string
	// proved is the sign-in or the last valid signature over a challenge.
	proved time.Time
	// challenges are the one-time challenges not used yet.
	challenges []challenge
	// cur is the key of the cookie in force; newer, when hasNewer is set,
	// a newer one the browser has not used yet (cookie replacement).
	cur, newer [sha256.Size]byte
	hasNewer   bool
	// olds counts the replaced cookies kept in sessions.old.
	olds int
	// permit is the end of the permission of the server of a console
	// session and permitCode the code of the request it answers ("" =
	// none; SPEC §33.4).
	permit     time.Time
	permitCode string
}

// challenge is a one-time challenge of a console session: a signature
// over it extends the session (action "") or confirms an action.
type challenge struct {
	value   string
	expires time.Time
	action  string
	digest  string
}

// Bounds of the protection of a console session (SPEC §33.7).
const (
	// challengeTTL is how long a challenge can be signed.
	challengeTTL = 60 * time.Second
	// maxChallenges bounds the challenges a session keeps; a new one
	// drops the oldest.
	maxChallenges = 4
	// oldCookieGrace is how long a replaced cookie is still accepted
	// after the browser first used the new one; it never extends the
	// session.
	oldCookieGrace = 30 * time.Second
	// maxOldCookies bounds the replaced cookies kept per session.
	maxOldCookies = 16
)

// oldCookie is a replaced cookie of a console session.
type oldCookie struct {
	s     *session
	until time.Time
}

// found is the answer of sessions.get.
type found struct {
	sess session
	// sid is the key of the cookie in force, whichever cookie came.
	sid [sha256.Size]byte
	ok  bool
	// grace: the call came with a replaced cookie inside its 30 seconds.
	grace bool
	// ended is the reason a replaced cookie ended the session ("" none);
	// sess is the session that ended.
	ended string
}

type sessions struct {
	rand io.Reader
	// timeouts returns the idle and the full lifetime of the sessions of
	// an application; they follow the configuration across reloads.
	timeouts func(app string) (idle, full time.Duration)

	mu sync.Mutex
	// m holds every live cookie of a session: the one in force and a newer
	// one not used yet point to the same session.
	m map[[sha256.Size]byte]*session
	// old holds the replaced cookies of console sessions.
	old map[[sha256.Size]byte]oldCookie
	// seq counts the calls of endAccount; ended holds its value at the
	// last one of each account, and floor the value below which a mark
	// is too old to compare.
	seq, floor uint64
	ended      map[string]uint64
	// reqs are the requests of the console for a permission of the
	// server by their codes (requests.go).
	reqs map[string]*serverRequest
}

func newSessions(r io.Reader, timeouts func(app string) (idle, full time.Duration)) *sessions {
	return &sessions{rand: r, timeouts: timeouts, m: map[[sha256.Size]byte]*session{}, old: map[[sha256.Size]byte]oldCookie{}, ended: map[string]uint64{}, reqs: map[string]*serverRequest{}}
}

// token returns tokenBytes random bytes in the URL-safe text form.
func (t *sessions) token() (string, error) {
	b := make([]byte, tokenBytes)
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
		prev, ok := t.m[old]
		if ok {
			t.endLocked(prev)
		}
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
			if k == s.cur {
				n++
			}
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
	if id, err = t.token(); err != nil {
		return "", "", err
	}
	if csrf, err = t.token(); err != nil {
		return "", "", err
	}
	s.created, s.seen, s.verified, s.proved = now, now, now, now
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
	s.cur = sha256.Sum256([]byte(id))
	t.m[s.cur] = s
	return id, csrf, nil
}

// endLocked removes every cookie of s; its replaced cookies die with it
// (live reports them gone).
func (t *sessions) endLocked(s *session) {
	delete(t.m, s.cur)
	if s.hasNewer {
		delete(t.m, s.newer)
	}
}

// live reports whether s is still in the table.
func (t *sessions) live(s *session) bool { return t.m[s.cur] == s }

func (t *sessions) countLocked(app, key string, staged bool) int {
	n := 0
	for k, s := range t.m {
		if k == s.cur && s.app == app && s.key == key && (s.step != "") == staged {
			n++
		}
	}
	return n
}

func (t *sessions) dropOldestLocked(app, key string, staged bool) {
	var oldest *session
	for k, s := range t.m {
		if k == s.cur && s.app == app && s.key == key && (s.step != "") == staged && (oldest == nil || s.created.Before(oldest.created)) {
			oldest = s
		}
	}
	if oldest != nil {
		t.endLocked(oldest)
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

// get returns a copy of the live session of id for app and marks it
// seen, unless quiet: the signatures of the page keep the key fresh but
// are not the activity of a person. The first call with a new cookie
// retires the previous one, which then has oldCookieGrace; a replaced
// cookie used after it ends the session (found.ended).
func (t *sessions) get(app, id string, now time.Time, quiet bool) found {
	k := sha256.Sum256([]byte(id))
	t.mu.Lock()
	defer t.mu.Unlock()
	if id == "" {
		return found{}
	}
	if s, ok := t.m[k]; ok {
		if t.expired(s, now) {
			t.endLocked(s)
			return found{}
		}
		if s.app != app {
			return found{}
		}
		if s.hasNewer && k == s.newer {
			t.retireLocked(s, now)
		}
		if !quiet {
			s.seen = now
		}
		return found{sess: *s, sid: s.cur, ok: true}
	}
	o, ok := t.old[k]
	if !ok {
		return found{}
	}
	if !t.live(o.s) || t.expired(o.s, now) || o.s.app != app {
		delete(t.old, k)
		return found{}
	}
	if now.Before(o.until) {
		return found{sess: *o.s, sid: o.s.cur, ok: true, grace: true}
	}
	t.endLocked(o.s)
	delete(t.old, k)
	return found{sess: *o.s, ended: EndOldCookie}
}

// retireLocked makes the newer cookie of s the one in force; the previous
// one is kept as replaced, accepted for oldCookieGrace.
func (t *sessions) retireLocked(s *session, now time.Time) {
	if s.olds >= maxOldCookies {
		var first [sha256.Size]byte
		var at time.Time
		for k, o := range t.old {
			if o.s == s && (at.IsZero() || o.until.Before(at)) {
				first, at = k, o.until
			}
		}
		if !at.IsZero() {
			delete(t.old, first)
			s.olds--
		}
	}
	t.old[s.cur] = oldCookie{s: s, until: now.Add(oldCookieGrace)}
	s.olds++
	delete(t.m, s.cur)
	s.cur, s.hasNewer = s.newer, false
}

// rotate gives the session of k a new cookie after a valid signature and
// records the signature. The cookie in force stays so until the browser
// calls with the new one; a newer cookie that was never used (its answer
// was lost) is dropped.
func (t *sessions) rotate(k [sha256.Size]byte, now time.Time) (string, error) {
	id, err := t.token()
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[k]
	if !ok || k != s.cur {
		return "", errStale
	}
	if s.hasNewer {
		delete(t.m, s.newer)
	}
	s.newer, s.hasNewer = sha256.Sum256([]byte(id)), true
	t.m[s.newer] = s
	s.proved = now
	return id, nil
}

// newChallenge creates a one-time challenge of the session of k; action
// and digest name what a signature over it confirms ("" extends the
// session).
func (t *sessions) newChallenge(k [sha256.Size]byte, action, digest string, now time.Time) (string, error) {
	v, err := t.token()
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[k]
	if !ok {
		return "", errStale
	}
	kept := s.challenges[:0:0]
	for _, c := range s.challenges {
		if now.Before(c.expires) {
			kept = append(kept, c)
		}
	}
	if len(kept) >= maxChallenges {
		kept = kept[1:]
	}
	kept = append(kept, challenge{value: v, expires: now.Add(challengeTTL), action: action, digest: digest})
	s.challenges = kept
	return v, nil
}

// takeChallenge removes the challenge v of the session of k and returns
// it while it is still valid.
func (t *sessions) takeChallenge(k [sha256.Size]byte, v string, now time.Time) (challenge, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[k]
	if !ok || v == "" {
		return challenge{}, false
	}
	for i, c := range s.challenges {
		if subtle.ConstantTimeCompare([]byte(c.value), []byte(v)) == 1 {
			s.challenges = append(s.challenges[:i:i], s.challenges[i+1:]...)
			return c, now.Before(c.expires)
		}
	}
	return challenge{}, false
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
	if s, ok := t.m[k]; ok {
		t.endLocked(s)
	}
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
			if k == s.cur {
				n++
			}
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
	for k, o := range t.old {
		if !t.live(o.s) {
			delete(t.old, k)
		}
	}
}

func (t *sessions) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for k, s := range t.m {
		if k == s.cur {
			n++
		}
	}
	return n
}
