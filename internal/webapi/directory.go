package webapi

// This file: the administrators from the directory (SPEC §19.2, §32.1,
// §32.2): their sign-in, the link from an administrator of the role
// admin that sets the console password and connects the 2FA, and the
// change of the console password.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/vault"
)

// Further reasons of web_login_fail for accounts of the directory.
const (
	// ReasonNotEnrolled: the account is in a role group but its 2FA is not
	// connected yet, so nothing else was checked.
	ReasonNotEnrolled = "totp_not_enrolled"
	// ReasonNoAccess: the directory or a block here refuses the account.
	ReasonNoAccess = "no_access"
	// ReasonNoID: the entry of the account has no identifier of its own its
	// records are found by, so for Insigno it does not exist (SPEC §50.2).
	ReasonNoID = "no_id"
	// ReasonNameHeld: the account has a name that belonged to another entry and
	// waits for a decision of an administrator (SPEC §50.3).
	ReasonNameHeld = "name_held"
	// ReasonEntryGone: the directory has no entry with the identifier of the
	// account now; the password was not sent (SPEC §50.2, rule 5).
	ReasonEntryGone = "entry_gone"
	// ReasonLinkInvalid: the name and the code of a link do not match.
	ReasonLinkInvalid = "link_invalid"
	// ReasonNoConsolePassword: the account has no console password yet
	// (SPEC §32.2).
	ReasonNoConsolePassword = "no_console_password"
)

// Errors of the connection of 2FA.
var (
	// ErrRefused is the one answer to every wrong pair of name and link
	// code: unknown account, no role, no link, wrong or expired code.
	ErrRefused = errors.New("webapi: the name or the code of the link is not valid")
	// ErrCode reports a 2FA code that does not confirm the secret.
	ErrCode = errors.New("webapi: the 2FA code is not valid")
	// ErrCodeNeighbor is ErrCode for the right code of the 30 seconds before
	// or after (SPEC §43.2): the answer is that of a wrong code, and nothing
	// is counted.
	ErrCodeNeighbor = fmt.Errorf("%w now", ErrCode)
	// ErrStep reports a step of a link taken out of order: the first step
	// is to be taken again.
	ErrStep = errors.New("webapi: start the link again")
	// ErrLocked reports an account locked for too many wrong passwords:
	// the password was not checked. Only a right pair gets this far, and
	// the answer is that of a wrong password.
	ErrLocked = errors.New("webapi: the account is locked")
	// ErrDirectoryDown reports, after a right pair, that the directory
	// could not check the password.
	ErrDirectoryDown = errors.New("webapi: the directory cannot be asked")
)

// DirAdmin is an administrator from the directory.
type DirAdmin struct {
	// Key identifies the account across its names.
	Key string
	// Name is the account name for the panel and the audit.
	Name string
	// Role is viewer, operator or admin.
	Role string
}

// SignIn is the outcome of a sign-in check.
type SignIn struct {
	Admin DirAdmin
	// Reason is the web_login_fail reason of a refusal ("" = accepted).
	Reason string
	// Checked reports that a password check ran; its duration becomes the
	// least time a refusal takes.
	Checked bool
	// Expired: the console password is past its age (SPEC §31.9); the
	// session opens only the change of it.
	Expired bool
	// Cause is why the console password must be changed when it is not
	// expired: CauseAdmin or CauseBreached; the session opens only the
	// change of it as well.
	Cause string
}

// Causes of a password that must be changed before anything else (SPEC
// §31.9).
const (
	CauseExpired  = "expired"
	CauseAdmin    = "admin"
	CauseBreached = "breached"
	// CauseSeparator: it ends with the separator of the 2FA code (SPEC
	// §35.3); never a console password.
	CauseSeparator = "separator"
)

// causeOf is the cause of a sign-in result: CauseExpired when expired.
func causeOf(expired bool, cause string) string {
	if expired {
		return CauseExpired
	}
	return cause
}

// Enrolment is what the page for connecting 2FA shows once: the secret as
// text and as an otpauth URI.
type Enrolment struct {
	Account string `json:"account"`
	Secret  string `json:"secret"`
	URI     string `json:"uri"`
}

// LinkSteps tells which steps a console link takes (SPEC §32.1, §32.2).
type LinkSteps struct {
	Account string `json:"account"`
	// Password: the link sets the console password (server.mode = vault
	// or standalone).
	Password bool `json:"password"`
	// Code: the authenticator app is connected with a link, so the step
	// of the console password asks for a code from it and the link takes
	// no step for the app.
	Code bool `json:"code"`
	// MinLength is the least length of a console password.
	MinLength int `json:"min_length,omitempty"`
}

// ConsoleAccount is the console sign-in of a signed-in administrator from
// the directory: never a secret.
type ConsoleAccount struct {
	// PasswordApplies: the console asks for a console password.
	PasswordApplies bool `json:"password_applies"`
	// PasswordSet is when the console password was set.
	PasswordSet *time.Time `json:"password_set,omitempty"`
	// TOTPOrigin is link or self; "" without an authenticator app.
	TOTPOrigin string `json:"totp_origin,omitempty"`
	// MinLength is the least length of a console password.
	MinLength int `json:"min_length,omitempty"`
	// Sessions are the sessions of the console the person has open,
	// absent while the console password must be changed first.
	Sessions []OpenSession `json:"sessions,omitempty"`
}

// Directory checks the administrators from the directory. It follows the
// running configuration.
type Directory interface {
	// AdminsEnabled reports whether accounts of the directory can sign in:
	// role groups are configured and there is a store.
	AdminsEnabled() bool
	// AdminName returns the account name and the account key of the one
	// administrator a typed name denotes, whatever its spelling; "" when
	// it denotes none.
	AdminName(name string) (account, key string)
	// AdminSignIn checks the name, the password and the 2FA code. The
	// order is fixed: the role, the access state, connected 2FA, the
	// password, the code (SPEC §19.2). An error means the check could not
	// be made (the directory or the store is not available).
	AdminSignIn(ctx context.Context, name, password, code string) (SignIn, error)
	// AdminDirectoryTime is how long the directory takes to check the
	// password of an administrator at most, as a rule, now; 0 where the
	// console asks no directory. Every refusal of an account of the
	// directory takes at least as long.
	AdminDirectoryTime() time.Duration
	// AdminCode checks a fresh 2FA code of a signed-in administrator: nil,
	// ErrCode or ErrCodeNeighbor.
	AdminCode(key, code string) error
	// AdminRole returns the role the account has now; "" when it may not
	// use the panel any more.
	AdminRole(key string) string
	// LinkCheck checks the name and the code of a console link and tells
	// its steps; ErrRefused for every wrong pair. The link stays valid.
	LinkCheck(ctx context.Context, name, link string) (LinkSteps, error)
	// LinkPassword takes the new console password (and the code when the
	// app is connected with a link). With the app connected it keeps the
	// password, uses the link up and returns the key of the account;
	// otherwise the password waits for the step of the app (key ""). A
	// *vault.PolicyError names the rules a refused password breaks.
	LinkPassword(ctx context.Context, name, link, password, code string) (string, error)
	// LinkAppStart returns a new 2FA secret to confirm; ErrStep when the
	// console password has not been taken yet.
	LinkAppStart(ctx context.Context, name, link string) (Enrolment, error)
	// LinkAppConfirm connects the secret of LinkAppStart once code
	// confirms it, keeps the console password of LinkPassword, uses the
	// link up and returns the key of the account.
	LinkAppConfirm(ctx context.Context, name, link, code string) (string, error)
	// ConsoleAccount describes the console sign-in of the account.
	ConsoleAccount(key string) (ConsoleAccount, error)
	// ConsolePasswordChange changes the console password: the one in
	// force and a 2FA code confirm it (SPEC §32.2). ErrPassword, ErrCode
	// or a *vault.PolicyError otherwise; the code is used only for a
	// password that is accepted.
	ConsolePasswordChange(ctx context.Context, key, current, code, password string) error
}

// LinkRequest is a step of a console link.
type LinkRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Password string `json:"password,omitempty"`
	Code     string `json:"code,omitempty"`
}

// LinkPasswordAnswer tells whether the link is used up after the step of
// the console password.
type LinkPasswordAnswer struct {
	Done bool `json:"done"`
}

// ConsolePasswordRequest changes the console password.
type ConsolePasswordRequest struct {
	Current  string `json:"current"`
	Code     string `json:"code"`
	Password string `json:"password"`
}

// countName returns the name the failed sign-ins of a typed name are
// counted under: that of the account (accountCounter) when the typed name
// denotes one account of the directory (resolve), whatever its spelling,
// otherwise the typed name itself. So no spelling of a name has a counter
// of its own, and a sign-in clears only the failures of the account that
// signed in.
func countName(resolve func(string) (string, string), typed string) string {
	if resolve != nil {
		if name, key := resolve(strings.TrimSpace(typed)); name != "" {
			return accountCounter(name, key)
		}
	}
	return normalizeName(typed)
}

// accountCounter is the name the failures of an account of the directory
// are counted under: its account name, for people, and its key, which
// tells apart two accounts with one name (two directories may hold the
// same sAMAccountName).
func accountCounter(name, key string) string {
	n := normalizeName(name)
	if room := max(maxNameLen-len(key)-1-maxPlaceLen, 0); len(n) > room {
		n = strings.ToValidUTF8(n[:room], "")
	}
	return n + "/" + key
}

// sessionCounter is the name the failures of a signed-in account are
// counted under: the one its sign-in was counted under.
func sessionCounter(sess *session) string {
	if sess.kind == KindEmergency {
		return normalizeName(sess.account)
	}
	return accountCounter(sess.account, sess.key)
}

// adminName is countName for a name typed in the panel.
func (s *Server) adminName(typed string) string {
	if !s.directoryEnabled() {
		return normalizeName(typed)
	}
	return countName(s.o.Directory.AdminName, typed)
}

// adminDirectoryTime is AdminDirectoryTime, 0 without a directory.
func (s *Server) adminDirectoryTime() time.Duration {
	if s.o.Directory == nil {
		return 0
	}
	return s.o.Directory.AdminDirectoryTime()
}

// portalDirectoryTime is PortalDirectoryTime, 0 without a user page.
func (s *Server) portalDirectoryTime() time.Duration {
	if s.o.Portal == nil {
		return 0
	}
	return s.o.Portal.PortalDirectoryTime()
}

// checkTimes are the durations of the last password checks of a page. A
// refusal waits for the usual longest of them and not for their average: half
// of the checks take longer than that, and a name whose password is checked
// would be refused later than one that is not.
type checkTimes struct {
	mu   sync.Mutex
	last [32]time.Duration
	n    int // checks so far
}

// took records one more check.
func (c *checkTimes) took(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last[c.n%len(c.last)] = d
	c.n++
}

// usual is how long a check takes at most, as a rule: p95 of the last ones, 0
// before the first. The longest one of a few does not count, so a single slow
// check does not hold every refusal after it.
func (c *checkTimes) usual() time.Duration {
	c.mu.Lock()
	s := slices.Clone(c.last[:min(c.n, len(c.last))])
	c.mu.Unlock()
	if len(s) == 0 {
		return 0
	}
	slices.Sort(s)
	return s[(len(s)-1)*95/100]
}

// directoryEnabled reports whether accounts of the directory can sign in.
func (s *Server) directoryEnabled() bool {
	return s.o.Directory != nil && s.o.Directory.AdminsEnabled()
}

// signInDirectory runs the check of an account of the directory for a request
// that started then, and feeds the floor of refusals.
func (s *Server) signInDirectory(ctx context.Context, req *LoginRequest, started time.Time) (SignIn, error) {
	password := req.Password
	if len(password) > maxPasswordBytes {
		password = ""
	}
	res, err := s.o.Directory.AdminSignIn(ctx, strings.TrimSpace(req.Username), password, req.Code)
	if res.Checked {
		s.dirFloor.took(time.Since(started))
	}
	return res, err
}

// refuseLink writes the one answer every wrong pair of name and link gets.
func refuseLink(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, "invalid_link", "the name or the code of the link is not valid")
}

// enroll runs one step of the connection of 2FA behind the sign-in
// limits; it writes every refusal and reports whether the step passed.
func (s *Server) enroll(w http.ResponseWriter, c *call, username string, step func() error) bool {
	_, ok := s.linkStep(w, c, KindDirectory, s.directoryEnabled(), username, s.adminName, step)
	return ok
}

// linkStep runs one step that checks a name and the code of a link,
// behind the sign-in limits; it writes every refusal and reports whether
// the step passed and the name the failures of username are counted
// under (nameOf, see countName). kind is the kind of account in the
// events; enabled tells whether this kind of account can use a link here
// at all. A locked address is refused before the name is looked up, so
// its requests stay cheap.
func (s *Server) linkStep(w http.ResponseWriter, c *call, kind string, enabled bool, username string, nameOf func(string) string, step func() error) (string, bool) {
	now := s.o.Now()
	event := func(reason string) {
		s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: cleanName(username), Reason: reason,
			Data: map[string]any{"app": c.app, "kind": kind}})
	}
	if s.counters.blocked(c.app, c.ip, "", c.st.lim, now) {
		event(ReasonBlocked)
		refuseLink(w)
		return "", false
	}
	name := nameOf(username)
	end, allowed := s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	if !allowed {
		event(ReasonBlocked)
		refuseLink(w)
		return name, false
	}
	if !enabled {
		event(ReasonUnavailable)
		s.countFailure(c, name, now)
		refuseLink(w)
		return name, false
	}
	err := step()
	var pe *vault.PolicyError
	switch {
	case err == nil:
		return name, true
	case errors.As(err, &pe):
		// The pair was right and the link stays valid: nothing is counted.
		writePolicy(w, pe)
	case errors.Is(err, ErrCode):
		event(codeReason(err))
		if countsCode(err) {
			s.countFailure(c, name, now)
		}
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
	case errors.Is(err, ErrPassword):
		// The pair was right, the password of the directory was not.
		event(ReasonInvalid)
		s.countFailure(c, name, now)
		refuseDirectoryPassword(w)
	case errors.Is(err, ErrLocked):
		event(ReasonBlocked)
		refuseDirectoryPassword(w)
	case errors.Is(err, ErrDirectoryDown):
		s.log.Warn("password of the directory not checked", "err", err)
		event(ReasonUnavailable)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "directory_unavailable", "the directory cannot be asked, try again later")
	case errors.Is(err, ErrRefused):
		event(ReasonLinkInvalid)
		s.countFailure(c, name, now)
		refuseLink(w)
	case errors.Is(err, ErrNoticeRequired):
		// The pair was right: the person reads the notice first.
		writeError(w, http.StatusConflict, "notice_required", "read the data processing notice first")
	case errors.Is(err, api.ErrNotVault):
		// No own passwords here (server.mode = proxy): their links do not
		// exist, whatever the name.
		writeError(w, http.StatusNotFound, "not_found", "no such call")
	case errors.Is(err, ErrStep):
		// The pair was right: the page takes the link from its first step.
		writeError(w, http.StatusConflict, "link_step", "start the link again")
	default:
		// The store or the selection could not be read: not the person's
		// failure, so it is not counted; the answer stays the same.
		s.log.Warn("link not checked", "err", err)
		event(ReasonUnavailable)
		refuseLink(w)
	}
	return name, false
}

// refuseDirectoryPassword answers a wrong password of the directory and a
// locked account alike.
func refuseDirectoryPassword(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, ReasonInvalid, "the password was not accepted")
}

func (s *Server) handleLinkCheck(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkRequest
	if !decode(w, r, &req) {
		return
	}
	var out LinkSteps
	ok := s.enroll(w, c, req.Username, func() (err error) {
		out, err = s.o.Directory.LinkCheck(r.Context(), strings.TrimSpace(req.Username), req.Link)
		return err
	})
	if ok {
		writeJSON(w, out)
	}
}

func (s *Server) handleLinkPassword(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.Password) > maxPasswordBytes {
		writeError(w, http.StatusBadRequest, "bad_request", "the password is too long")
		return
	}
	key := ""
	ok := s.enroll(w, c, req.Username, func() (err error) {
		key, err = s.o.Directory.LinkPassword(r.Context(), strings.TrimSpace(req.Username), req.Link, req.Password, req.Code)
		return err
	})
	if !ok {
		return
	}
	if key != "" {
		s.linkDone(c, req.Username, key)
	}
	writeJSON(w, LinkPasswordAnswer{Done: key != ""})
}

func (s *Server) handleLinkAppStart(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkRequest
	if !decode(w, r, &req) {
		return
	}
	var out Enrolment
	ok := s.enroll(w, c, req.Username, func() (err error) {
		out, err = s.o.Directory.LinkAppStart(r.Context(), strings.TrimSpace(req.Username), req.Link)
		return err
	})
	if ok {
		writeJSON(w, out)
	}
}

func (s *Server) handleLinkAppConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkRequest
	if !decode(w, r, &req) {
		return
	}
	key := ""
	ok := s.enroll(w, c, req.Username, func() (err error) {
		key, err = s.o.Directory.LinkAppConfirm(r.Context(), strings.TrimSpace(req.Username), req.Link, req.Code)
		return err
	})
	if ok {
		s.linkDone(c, req.Username, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

// linkDone clears the failures of a used link and ends every web session
// of the account: the new console password and 2FA open the console from
// now on, as after a new password.
func (s *Server) linkDone(c *call, username, key string) {
	s.counters.succeed(c.app, s.adminName(username))
	s.endAccount(key)
}

// consoleSelf reports whether the session is an account of the directory,
// the only kind with a console sign-in to change.
func (s *Server) consoleSelf(w http.ResponseWriter, c *call) bool {
	if c.sess.kind != KindDirectory || s.o.Directory == nil {
		writeError(w, http.StatusNotFound, "not_found", "only an account of the directory has an admin panel sign-in here")
		return false
	}
	return true
}

// handleConsoleAccount shows the console sign-in of the caller; that of
// the emergency administrator is in the configuration file, so only its
// sessions are shown.
func (s *Server) handleConsoleAccount(w http.ResponseWriter, _ *http.Request, c *call) {
	var out ConsoleAccount
	if c.sess.kind != KindEmergency {
		if !s.consoleSelf(w, c) {
			return
		}
		var err error
		if out, err = s.o.Directory.ConsoleAccount(c.sess.key); err != nil {
			s.panelError(w, err)
			return
		}
	}
	if c.sess.step == "" {
		out.Sessions = s.ownSessions(c)
	}
	writeJSON(w, out)
}

// handleConsolePassword changes the console password of the signed-in
// account. Every web session of the account ends, this one included, as
// after a new password (SPEC §18.6).
func (s *Server) handleConsolePassword(w http.ResponseWriter, r *http.Request, c *call) {
	if !s.consoleSelf(w, c) {
		return
	}
	var req ConsolePasswordRequest
	if !decode(w, r, &req) {
		return
	}
	now := s.o.Now()
	name := sessionCounter(c.sess)
	refuse := func() {
		writeError(w, http.StatusForbidden, ReasonInvalid, "the password or the code was not accepted")
	}
	fail := func(reason string) {
		s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: c.sess.account, Key: c.sess.personKey(), Reason: reason,
			Data: map[string]any{"app": c.app, "kind": c.sess.kind}})
	}
	end, allowed := s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	if !allowed {
		fail(ReasonBlocked)
		refuse()
		return
	}
	if len(req.Password) > maxPasswordBytes {
		writeError(w, http.StatusBadRequest, "bad_request", "the password is too long")
		return
	}
	err := s.o.Directory.ConsolePasswordChange(r.Context(), c.sess.key, bounded(req.Current), req.Code, req.Password)
	var pe *vault.PolicyError
	switch {
	case err == nil:
		s.endAccount(c.sess.key)
		w.WriteHeader(http.StatusNoContent)
	case errors.As(err, &pe):
		writePolicy(w, pe)
	case errors.Is(err, ErrPassword), errors.Is(err, ErrCode):
		reason := ReasonInvalid
		if errors.Is(err, ErrCode) {
			reason = codeReason(err)
		}
		fail(reason)
		if countsCode(err) {
			s.countUser(c, name, now)
		}
		refuse()
	default:
		s.panelError(w, err)
	}
}
