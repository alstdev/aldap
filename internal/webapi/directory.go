package webapi

// This file: the administrators from the directory (SPEC §19.2): their
// sign-in and the connection of their 2FA with a link from an
// administrator of the role admin.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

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
	// ReasonLinkInvalid: the name and the code of a link do not match.
	ReasonLinkInvalid = "link_invalid"
)

// Errors of the connection of 2FA.
var (
	// ErrRefused is the one answer to every wrong pair of name and link
	// code: unknown account, no role, no link, wrong or expired code.
	ErrRefused = errors.New("webapi: the name or the code of the link is not valid")
	// ErrCode reports a 2FA code that does not confirm the secret.
	ErrCode = errors.New("webapi: the 2FA code is not valid")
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
}

// Enrolment is what the page for connecting 2FA shows once: the secret as
// text and as an otpauth URI.
type Enrolment struct {
	Account string `json:"account"`
	Secret  string `json:"secret"`
	URI     string `json:"uri"`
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
	// AdminCode checks a fresh 2FA code of a signed-in administrator.
	AdminCode(key, code string) bool
	// AdminRole returns the role the account has now; "" when it may not
	// use the panel any more.
	AdminRole(key string) string
	// EnrollStart checks the name and the code of an admin_2fa link and
	// returns a new 2FA secret to confirm; ErrRefused for every wrong pair.
	EnrollStart(ctx context.Context, name, link string) (Enrolment, error)
	// EnrollConfirm connects the secret of EnrollStart once code confirms
	// it and uses the link up, and returns the key of the account;
	// ErrRefused or ErrCode otherwise.
	EnrollConfirm(ctx context.Context, name, link, code string) (string, error)
}

// EnrollStartRequest opens the connection of 2FA with a link.
type EnrollStartRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
}

// EnrollConfirmRequest confirms the secret with a code of the application.
type EnrollConfirmRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Code     string `json:"code"`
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
	if room := max(maxNameLen-len(key)-1, 0); len(n) > room {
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

// feed moves the average duration of a check towards d.
func feed(floor *atomic.Int64, d time.Duration) {
	for {
		old := floor.Load()
		next := int64(d)
		if old != 0 {
			next = old + (int64(d)-old)/4
		}
		if floor.CompareAndSwap(old, next) {
			return
		}
	}
}

// directoryEnabled reports whether accounts of the directory can sign in.
func (s *Server) directoryEnabled() bool {
	return s.o.Directory != nil && s.o.Directory.AdminsEnabled()
}

// signInDirectory runs the check of an account of the directory and
// feeds the floor of refusals.
func (s *Server) signInDirectory(ctx context.Context, req *LoginRequest) (SignIn, error) {
	password := req.Password
	if len(password) > maxPasswordBytes {
		password = ""
	}
	t0 := time.Now()
	res, err := s.o.Directory.AdminSignIn(ctx, strings.TrimSpace(req.Username), password, req.Code)
	if res.Checked {
		feed(&s.dirFloor, time.Since(t0))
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
		event(ReasonTOTPInvalid)
		s.countFailure(c, name, now)
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
	case errors.Is(err, ErrRefused):
		event(ReasonLinkInvalid)
		s.countFailure(c, name, now)
		refuseLink(w)
	case errors.Is(err, ErrNoticeRequired):
		// The pair was right: the person reads the notice first.
		writeError(w, http.StatusConflict, "notice_required", "read the data processing notice first")
	default:
		// The store or the selection could not be read: not the person's
		// failure, so it is not counted; the answer stays the same.
		s.log.Warn("link not checked", "err", err)
		event(ReasonUnavailable)
		refuseLink(w)
	}
	return name, false
}

func (s *Server) handleEnrollStart(w http.ResponseWriter, r *http.Request, c *call) {
	var req EnrollStartRequest
	if !decode(w, r, &req) {
		return
	}
	var out Enrolment
	ok := s.enroll(w, c, req.Username, func() (err error) {
		out, err = s.o.Directory.EnrollStart(r.Context(), strings.TrimSpace(req.Username), req.Link)
		return err
	})
	if ok {
		writeJSON(w, out)
	}
}

func (s *Server) handleEnrollConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req EnrollConfirmRequest
	if !decode(w, r, &req) {
		return
	}
	key := ""
	ok := s.enroll(w, c, req.Username, func() (err error) {
		key, err = s.o.Directory.EnrollConfirm(r.Context(), strings.TrimSpace(req.Username), req.Link, req.Code)
		return err
	})
	if ok {
		s.counters.succeed(c.app, s.adminName(req.Username))
		// The replaced 2FA opens nothing more: every web session of the
		// account ends, as after a new password.
		s.endAccount(key)
		w.WriteHeader(http.StatusNoContent)
	}
}
