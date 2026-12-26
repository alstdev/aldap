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

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/useragent"
)

// tokenBytes is the size of every session secret: the identifier, the
// CSRF token and the challenge of the key (SPEC §20.2: 256 random bits).
const tokenBytes = 32

// refBytes is the size of the part every cookie of one session of the
// user page starts with: by it a cookie replaced long ago is recognized
// without a list of all of them. refLen is its length in a cookie.
const (
	refBytes = 16
	refLen   = 22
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
	// ip is the address of the last action of the person, kept in memory
	// only; agent names the browser of the sign-in and its system.
	ip    string
	agent useragent.Name
	// mark names the session on the account page (OpenSession.ID); no
	// cookie follows from it.
	mark string
	// busy lets one form that ends other sessions through at a time.
	busy chan struct{}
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
	// console marks a session of the user page whose account had a role in
	// the console at the sign-in.
	console bool

	created  time.Time
	seen     time.Time
	verified time.Time
	csrf     [sha256.Size]byte

	// The protection of a session (SPEC §33.7, §36.6). bound is the
	// network of the address at sign-in: the address itself, an IPv6
	// address as its /64. A console session keeps to it; on the user page
	// only the actions that act as a second factor do.
	bound netip.Prefix
	// pub is the key the browser created at sign-in; keyID its thumbprint,
	// by which the page finds the private half. A session of the user page
	// may have none: the page works without scripts.
	pub   *ecdsa.PublicKey
	keyID string
	// coded marks a sign-in whose 2FA code was checked; trusted is until
	// when the key is kept as that of a trusted browser, zero for a key
	// that goes with the session (SPEC §39.2).
	coded   bool
	trusted time.Time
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
	// ref is the key in sessions.refs and prefix the start of every cookie
	// of a session of the user page; issued are its cookies the browser
	// has not used yet, given out instead of the one in force, and beside
	// those given out together with it (sessions.renew).
	ref            [sha256.Size]byte
	prefix         string
	issued, beside []issuedCookie
	// past are its replaced cookies inside their 30 seconds; at is the end
	// of them.
	past []issuedCookie
	// permit is the end of the permission of the server of a console
	// session and permitCode the code of the request it answers ("" =
	// none; SPEC §33.4).
	permit     time.Time
	permitCode string
}

// issuedCookie is a cookie of the user page the browser has not used yet.
type issuedCookie struct {
	key [sha256.Size]byte
	at  time.Time
}

// maxIssued bounds the unused cookies of a session of the user page that
// wait beside the one in force: pages opened at the same time get one
// each. maxPast bounds its replaced cookies kept for their 30 seconds; one
// pushed out counts as replaced for longer.
const (
	maxIssued = 4
	maxPast   = 64
)

// challenge is a one-time challenge of a session: a signature over it
// extends a console session (action "") or confirms an action.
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
	// confirmGrace is how long the cookie a session had before a 2FA code
	// confirmed an action is still accepted, for a call that was on its way
	// (SPEC §43.8).
	confirmGrace = 10 * time.Second
	// maxOldCookies bounds the replaced cookies kept per session: all those
	// of the longest session whose page signs as often as it can, at half
	// of the shortest session_proof.
	maxOldCookies = int(config.WebMaxSessionMax / (config.WebMinSessionProof / 2))
)

// oldCookie is a replaced cookie of a session. verified is the last 2FA
// check when it was replaced: a later one never counts for it.
type oldCookie struct {
	s        *session
	until    time.Time
	verified time.Time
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
	// proof is the time a console session lives without a signature.
	proof func() time.Duration

	mu sync.Mutex
	// m holds every live cookie of a session: the one in force and the
	// newer ones not used yet point to the same session.
	m map[[sha256.Size]byte]*session
	// old holds the replaced cookies: those of a console session, and
	// those of the user page inside their 30 seconds.
	old map[[sha256.Size]byte]oldCookie
	// refs finds a session of the user page by the part all its cookies
	// start with, so a replaced one is known however old it is.
	refs map[[sha256.Size]byte]*session
	// seq counts the calls of endAccount; ended holds its value at the
	// last one of each account, and floor the value below which a mark
	// is too old to compare.
	seq, floor uint64
	ended      map[string]uint64
	// reqs are the requests of the console for a permission of the
	// server by their codes (requests.go).
	reqs map[string]*serverRequest
}

func newSessions(r io.Reader, timeouts func(app string) (idle, full time.Duration), proof func() time.Duration) *sessions {
	return &sessions{rand: r, timeouts: timeouts, proof: proof, m: map[[sha256.Size]byte]*session{}, old: map[[sha256.Size]byte]oldCookie{},
		refs: map[[sha256.Size]byte]*session{}, ended: map[string]uint64{}, reqs: map[string]*serverRequest{}}
}

// token returns tokenBytes random bytes in the URL-safe text form.
func (t *sessions) token() (string, error) { return t.random(tokenBytes) }

func (t *sessions) random(n int) (string, error) {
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
		if k == s.cur && s.kind != KindEmergency && s.key == key {
			t.endLocked(s)
		}
	}
}

// endOthers is endAccount but for the session of the cookie keep, which
// goes on: the person has just proved in it what the others were opened
// without.
func (t *sessions) endOthers(key string, keep [sha256.Size]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordEndLocked(key)
	kept := t.m[keep]
	for k, s := range t.m {
		if k == s.cur && s != kept && s.kind != KindEmergency && s.key == key {
			t.endLocked(s)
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
		if k == s.cur && s.kind == KindEmergency {
			t.endLocked(s)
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
	if id, err = t.token(); err != nil {
		return "", "", err
	}
	if csrf, err = t.token(); err != nil {
		return "", "", err
	}
	if s.mark, err = t.random(refBytes); err != nil {
		return "", "", err
	}
	s.busy = make(chan struct{}, 1)
	if s.app == AppPortal {
		if s.prefix, err = t.random(refBytes); err != nil {
			return "", "", err
		}
		s.ref = sha256.Sum256([]byte(s.prefix))
		id = s.prefix + id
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
		if t.lenLocked() >= maxSessions {
			return "", "", errSessionsFull
		}
	}
	staged := s.step != ""
	for t.countLocked(s.app, s.key, staged) >= maxSessionsPerAccount {
		t.dropOldestLocked(s.app, s.key, staged)
	}
	s.cur = sha256.Sum256([]byte(id))
	t.m[s.cur] = s
	if s.prefix != "" {
		t.refs[s.ref] = s
	}
	return id, csrf, nil
}

// endLocked removes every cookie of s; its replaced cookies die with it
// (live reports them gone).
func (t *sessions) endLocked(s *session) {
	delete(t.m, s.cur)
	if s.hasNewer {
		delete(t.m, s.newer)
	}
	for _, list := range [][]issuedCookie{s.issued, s.beside} {
		for _, c := range list {
			delete(t.m, c.key)
		}
	}
	if s.prefix != "" {
		delete(t.refs, s.ref)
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
// seen from the address ip, unless quiet: the signatures of the page keep
// the key fresh but are not the activity of a person. The first call with a new cookie
// retires the previous one, which then has oldCookieGrace; a replaced
// cookie used after it ends the session (found.ended). On the user page
// every cookie of the session but the live ones and those in their 30
// seconds is a replaced one (sessions.refs).
func (t *sessions) get(app, id, ip string, now time.Time, quiet bool) found {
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
		switch {
		case s.hasNewer && k == s.newer:
			t.retireLocked(s, now)
		case k != s.cur:
			t.useIssuedLocked(s, k, now)
		}
		if !quiet {
			s.seen, s.ip = now, ip
		}
		return found{sess: *s, sid: s.cur, ok: true}
	}
	o, ok := t.old[k]
	if !ok && len(id) > refLen {
		var s *session
		if s, ok = t.refs[sha256.Sum256([]byte(id[:refLen]))]; ok {
			o = oldCookie{s: s}
		}
	}
	if !ok {
		return found{}
	}
	if !t.live(o.s) || t.expired(o.s, now) || o.s.app != app {
		delete(t.old, k)
		return found{}
	}
	if now.Before(o.until) {
		f := found{sess: *o.s, sid: o.s.cur, ok: true, grace: true}
		f.sess.verified = o.verified
		return f
	}
	t.endLocked(o.s)
	delete(t.old, k)
	return found{sess: *o.s, ended: EndOldCookie}
}

// retireLocked makes the newer cookie of s the one in force; the previous
// one is kept as replaced, accepted for oldCookieGrace.
func (t *sessions) retireLocked(s *session, now time.Time) {
	t.replacedLocked(s, s.cur, now.Add(oldCookieGrace))
	s.cur, s.hasNewer = s.newer, false
}

// replacedLocked keeps the cookie k of s as a replaced one accepted until
// then.
func (t *sessions) replacedLocked(s *session, k [sha256.Size]byte, until time.Time) {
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
	t.old[k] = oldCookie{s: s, until: until, verified: s.verified}
	s.olds++
	delete(t.m, k)
}

// useIssuedLocked makes the cookie k of the user page, used for the first
// time, the one in force. Every other cookie of the session is replaced:
// it works for oldCookieGrace. Only the cookies given out together with k
// stay usable while k is in force: pages opened at the same time get one
// each, and the browser keeps the one whose answer came last. So two
// browsers with one session never both keep a live cookie: the call of
// the one that was left behind ends the session.
func (t *sessions) useIssuedLocked(s *session, k [sha256.Size]byte, now time.Time) {
	from, gone := &s.issued, s.beside
	if !hasCookie(s.issued, k) {
		from, gone = &s.beside, s.issued
	}
	together := (*from)[:0:0]
	for _, c := range *from {
		if c.key != k {
			together = append(together, c)
		}
	}
	replaced := make([][sha256.Size]byte, 0, 1+len(gone))
	replaced = append(replaced, s.cur)
	for _, c := range gone {
		replaced = append(replaced, c.key)
	}
	for _, old := range replaced {
		delete(t.m, old)
		until := now.Add(oldCookieGrace)
		t.old[old] = oldCookie{s: s, until: until, verified: s.verified}
		s.past = append(s.past[:len(s.past):len(s.past)], issuedCookie{key: old, at: until})
	}
	for len(s.past) > 0 && (len(s.past) > maxPast || !now.Before(s.past[0].at)) {
		delete(t.old, s.past[0].key)
		s.past = s.past[1:]
	}
	s.cur, s.issued, s.beside = k, nil, together
}

func hasCookie(list []issuedCookie, k [sha256.Size]byte) bool {
	for _, c := range list {
		if c.key == k {
			return true
		}
	}
	return false
}

// renew gives a session of the user page, extended by a call with the
// cookie k, a new cookie (SPEC §36.6); no signature is needed. The cookie
// in force stays so until the browser calls with a new one, so an answer
// lost on the way costs nothing. The answer is "" when the call gives
// none: k is a replaced cookie, or maxIssued newer ones are on their way.
// An unused cookie older than oldCookieGrace makes room: its answer was
// lost, or it lies in another browser and ends the session when it comes.
func (t *sessions) renew(k [sha256.Size]byte, now time.Time) (string, error) {
	secret, err := t.token()
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[k]
	if !ok || k != s.cur || s.prefix == "" {
		return "", nil
	}
	if len(s.issued) >= maxIssued {
		if now.Sub(s.issued[0].at) < oldCookieGrace {
			return "", nil
		}
		delete(t.m, s.issued[0].key)
		s.issued = s.issued[1:]
	}
	id := s.prefix + secret
	c := issuedCookie{key: sha256.Sum256([]byte(id)), at: now}
	s.issued = append(s.issued[:len(s.issued):len(s.issued)], c)
	t.m[c.key] = s
	return id, nil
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
	return t.addChallenge(k, challenge{action: action, digest: digest, expires: now.Add(challengeTTL)}, maxChallenges, now)
}

// addChallenge gives c a value and keeps it with the session of k, beside
// at most limit-1 others that are still valid.
func (t *sessions) addChallenge(k [sha256.Size]byte, ch challenge, limit int, now time.Time) (string, error) {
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
	if len(kept) >= limit {
		kept = kept[1:]
	}
	ch.value = v
	kept = append(kept, ch)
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

// confirm records a fresh 2FA check of the console session of k and gives
// the session a new cookie, in force at once (SPEC §43.8). The former ones
// are replaced: a call on its way with them is served for confirmGrace, but
// the check does not count for it, and a later one ends the session like
// every replaced cookie. The session keeps its key and its CSRF token.
func (t *sessions) confirm(k [sha256.Size]byte, now time.Time) (id string, s *session, err error) {
	if id, err = t.token(); err != nil {
		return "", nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[k]
	if !ok {
		return "", nil, errStale
	}
	until := now.Add(confirmGrace)
	if s.hasNewer {
		t.replacedLocked(s, s.newer, until)
		s.hasNewer = false
	}
	t.replacedLocked(s, s.cur, until)
	s.cur, s.verified = sha256.Sum256([]byte(id)), now
	t.m[s.cur] = s
	c := *s
	return id, &c, nil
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

// trust records that the key of s is that of a trusted browser until then.
func (t *sessions) trust(s *session, until time.Time) {
	t.mu.Lock()
	s.trusted = until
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
		if k == s.cur && match(s) {
			t.endLocked(s)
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
		if k == s.cur && t.expired(s, now) {
			t.endLocked(s)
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
	return t.lenLocked()
}

func (t *sessions) lenLocked() int {
	n := 0
	for k, s := range t.m {
		if k == s.cur {
			n++
		}
	}
	return n
}

// personKey is the record key of the account of the session (Event.Key);
// the emergency administrator is no account of the directory, whoever has
// the same name there.
func (s *session) personKey() string {
	if s.kind == KindEmergency {
		return events.KeyEmergency
	}
	return s.key
}
