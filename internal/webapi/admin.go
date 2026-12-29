package webapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/browsers"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/profile"
	"aldap/internal/totp"
)

// Reasons of web_login_fail. The answer to the browser is the same for
// all of them (SPEC §21.2); the reason is for the audit only. The one
// exception is ReasonServiceRefused: the directory refuses the service
// account of ALDAP (SPEC §32.4), answered with its own code so the page
// says that the sign-in stopped, not that the password is wrong.
const (
	ReasonInvalid        = "invalid_credentials"
	ReasonTOTPInvalid    = "totp_invalid"
	ReasonBlocked        = "blocked"
	ReasonUnavailable    = "unavailable"
	ReasonStepUpInvalid  = "step_up_invalid"
	ReasonServiceRefused = "service_refused"
)

// refuseStopped writes the answer to a sign-in while the directory
// refuses the service account of ALDAP (SPEC §32.4).
func refuseStopped(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	writeError(w, http.StatusServiceUnavailable, ReasonServiceRefused, "sign-in is stopped: the directory refuses the service account of Insigno")
}

// AdminInfo is what the sign-in form of the panel shows before a session
// exists (SPEC §21.2). It never names the mode (SPEC §32.6).
type AdminInfo struct {
	// Kinds lists the account kinds that can sign in: emergency, directory.
	Kinds []string `json:"kinds"`
	// Password is what an account of the directory signs in with:
	// PasswordConsole or PasswordDirectory.
	Password string `json:"password"`
	// DirectoryPassword names that password where it is the one of the
	// directory (config.PortalPasswordNames, SPEC §40.4).
	DirectoryPassword string `json:"directory_password,omitempty"`
	// BrowserDays is how long a browser without sign-ins is kept as a
	// trusted one: the page says so under the form (SPEC §39.10); 0
	// where no browser is recorded.
	BrowserDays int `json:"browser_days,omitempty"`
}

// What an account of the directory signs in to the console with.
const (
	// PasswordConsole: the console password (server.mode = vault or
	// standalone, SPEC §32.2).
	PasswordConsole = "console"
	// PasswordDirectory: the work password, checked by the directory.
	PasswordDirectory = "directory"
)

// LoginRequest is the sign-in form of the panel: everything is sent at once.
type LoginRequest struct {
	Kind     string `json:"kind"`
	Username string `json:"username"`
	Password string `json:"password"`
	Code     string `json:"code"`
	// Key is the public key the page created in the browser: an
	// uncompressed P-256 point in base64url (SPEC §33.7). A sign-in
	// without it is refused.
	Key string `json:"key"`
}

// SessionInfo describes a session without its secrets.
type SessionInfo struct {
	// Mode is server.mode, shown after sign-in only (SPEC §32.6).
	Mode    string `json:"mode"`
	Account string `json:"account"`
	Kind    string `json:"kind"`
	Role    string `json:"role"`
	// Expires is when the session ends if no further call is made.
	Expires time.Time `json:"expires"`
	// StepUpRequired tells that a sensitive action would ask for a 2FA
	// code now.
	StepUpRequired bool `json:"step_up_required"`
	// Version is the version of the core, for the bottom line of the
	// panel (SPEC §21.3).
	Version string `json:"version"`
	// ConfirmUntil is, in server.mode = standalone, until when a deletion
	// or a mass action needs no 2FA code; absent once that time passed.
	ConfirmUntil *time.Time `json:"confirm_until,omitempty"`
	// Privacy tells that the personal data section works (SPEC §27.1);
	// its pages are for the role admin.
	Privacy bool `json:"privacy,omitempty"`
	// DirectoryPassword is what people call the password of the directory
	// (config.PortalPasswordNames, SPEC §40.4); absent in standalone.
	DirectoryPassword string `json:"directory_password,omitempty"`
	// Step is set_password when the console password is past its age
	// (SPEC §31.9): the session opens the account page, the change of
	// the password and the sign-out only.
	Step string `json:"step,omitempty"`
	// Cause tells why with the step set_password: expired, admin or
	// breached.
	Cause string `json:"cause,omitempty"`
	// Console is what the configuration file lets the console change and
	// the notice of the values that do not apply (SPEC §32.11).
	Console *ConsoleInfo `json:"console,omitempty"`
	// ProofIn is how many seconds the page may wait before it signs a
	// challenge with the key of the session (SPEC §33.7).
	ProofIn int `json:"proof_in"`
	// Permit is the permission of the server of a session of the role
	// admin (SPEC §33.4); absent for the other roles.
	Permit *Permit `json:"permit,omitempty"`
	// Trusted: the key of the session is that of a trusted browser (SPEC
	// §39.2).
	Trusted *TrustedBrowser `json:"trusted,omitempty"`
	// Alerts are the states in which the server cannot work as it should
	// or is under attack (SPEC §42.2). The roles below admin see the
	// causes and since when, one of each.
	Alerts []api.Alert `json:"alerts,omitempty"`
}

// Login is the answer to a sign-in: the only place the session identifier
// and its CSRF token appear.
type Login struct {
	Session string `json:"session"`
	CSRF    string `json:"csrf"`
	SessionInfo
}

// StepUpRequest carries a fresh 2FA code.
type StepUpRequest struct {
	Code string `json:"code"`
}

func (s *Server) handleAdminInfo(w http.ResponseWriter, _ *http.Request, c *call) {
	info := AdminInfo{Kinds: []string{}, Password: PasswordDirectory}
	if s.o.Mode == "vault" || s.o.Mode == "standalone" {
		info.Password = PasswordConsole
	}
	if info.Password == PasswordDirectory && s.o.Panel != nil {
		info.DirectoryPassword = s.o.Panel.DirectoryPassword()
	}
	if c.st.emergency != nil {
		info.Kinds = append(info.Kinds, KindEmergency)
	}
	if s.directoryEnabled() {
		info.Kinds = append(info.Kinds, KindDirectory)
		info.BrowserDays = s.learnDays(browsers.PlaceConsole)
	}
	writeJSON(w, info)
}

func (s *Server) info(c *call, sess *session, now time.Time) SessionInfo {
	out := SessionInfo{Mode: s.o.Mode, Account: sess.account, Kind: sess.kind, Role: sess.role,
		Expires: s.sessions.expiry(sess).UTC(), StepUpRequired: now.Sub(sess.verified) > c.st.stepUp, Version: s.o.Version, Privacy: s.section() != nil, Step: sess.step}
	if sess.step == StepSetPassword {
		out.Cause = sess.cause
	}
	if sess.guarded() {
		out.ProofIn = seconds(proofDue(sess, c.st.proof, now))
	}
	if until := confirmUntil(c, sess); s.o.Own != nil && until.After(now) {
		until = until.UTC()
		out.ConfirmUntil = &until
	}
	if s.o.Panel != nil {
		ci := s.o.Panel.Console()
		out.Console, out.DirectoryPassword = &ci, s.o.Panel.DirectoryPassword()
		if sess.step == "" {
			out.Alerts = s.o.Panel.Alerts()
			if sess.role != admin {
				out.Alerts = api.AlertsBelowAdmin(out.Alerts)
			}
		}
	}
	out.Permit = s.permitOf(sess, c.sid, now)
	out.Trusted = trustedBrowser(sess)
	return out
}

// refuseLogin writes the one answer every failed sign-in gets.
func refuseLogin(w http.ResponseWriter) {
	writeError(w, http.StatusUnauthorized, ReasonInvalid, "sign-in failed")
}

// directoryLogin checks the sign-in of an administrator from the
// directory. A non-empty reason refuses it; counted tells whether the
// refusal counts against the account.
func (s *Server) directoryLogin(r *http.Request, c *call, req *LoginRequest, started time.Time) (sess *session, reason string, counted bool) {
	res, err := s.signInDirectory(r.Context(), req, started)
	if errors.Is(err, api.ErrServiceRefused) {
		// The console password and the code were right (vault,
		// standalone): not a failure of the account.
		return nil, ReasonServiceRefused, false
	}
	if err != nil {
		// The directory or the store is not available: not counted
		// against the account, answered like any refusal.
		s.log.Warn("sign-in of a directory account not checked", "err", err)
		return nil, ReasonUnavailable, false
	}
	if res.Reason != "" || roleRank[res.Admin.Role] == 0 {
		if res.Reason == "" {
			res.Reason = ReasonInvalid
		}
		// The lock of the directory was counted where the wrong passwords
		// were typed, as on the user page.
		return nil, res.Reason, res.Reason != ReasonBlocked && res.Reason != ReasonTOTPNeighbor
	}
	sess = &session{app: c.app, kind: KindDirectory, account: res.Admin.Name, key: res.Admin.Key, role: res.Admin.Role, ip: c.ip, agent: c.agent, coded: true}
	if sess.cause = causeOf(res.Expired, res.Cause); sess.cause != "" {
		// The console password is past its age or must be changed (SPEC
		// §31.9): the session opens the account page and the change of
		// the password only.
		sess.step = StepSetPassword
	}
	return sess, "", false
}

// ownerOf returns the mark of the emergency administrator for a sign-in
// with that name, refused or not: it is of no person of the directory.
func ownerOf(req *LoginRequest, st *state) string {
	if req.Kind == KindEmergency && st.emergency.owns(normalizeName(req.Username)) {
		return events.KeyEmergency
	}
	return ""
}

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request, c *call) {
	var req LoginRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Kind != KindEmergency && req.Kind != KindDirectory {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be emergency or directory")
		return
	}
	owner := ownerOf(&req, c.st)
	pub, keyID, err := parseSessionKey(req.Key)
	if err != nil {
		// Decided before the password is looked at, so the answer tells
		// nothing about the account; not counted as a failure.
		s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: cleanName(req.Username), Key: owner, Reason: ReasonNoSessionKey,
			Data: map[string]any{"app": c.app, "kind": req.Kind}})
		writeError(w, http.StatusBadRequest, ReasonNoSessionKey, "the browser did not create the key of the session")
		return
	}
	started := time.Now()
	now := s.o.Now()
	name, floor := normalizeName(req.Username), s.floor.usual
	if req.Kind == KindDirectory {
		// A blocked address does not reach the directory, not even to
		// look the name up.
		floor = func() time.Duration { return max(s.dirFloor.usual(), s.adminDirectoryTime()) }
		if !s.counters.blocked(c.app, c.ip, "", c.st.lim, now) {
			name = s.adminName(req.Username)
		}
	}
	mark := s.sessions.mark()
	end, allowed := s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	fail := func(reason string, counted bool) {
		if counted {
			s.countFailureOf(c, name, owner, now)
		}
		end() // counted: the padding below no longer holds the attempt
		s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: cleanName(req.Username), Key: owner, Reason: reason,
			Data: map[string]any{"app": c.app, "kind": req.Kind}})
		s.pad(r.Context(), started, floor())
		if reason == ReasonServiceRefused {
			refuseStopped(w)
			return
		}
		refuseLogin(w)
	}
	if !allowed {
		fail(ReasonBlocked, false)
		return
	}
	var sess *session
	switch {
	case req.Kind == KindEmergency && c.st.emergency != nil:
		var reason string
		var counted bool
		var err error
		if sess, reason, counted, err = s.emergencySession(r.Context(), c, name, &req, now); err != nil {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "busy", "too many sign-ins in progress, try again")
			return
		}
		if reason != "" {
			fail(reason, counted)
			return
		}
	case req.Kind == KindDirectory && s.directoryEnabled():
		var reason string
		var counted bool
		if sess, reason, counted = s.directoryLogin(r, c, &req, started); reason != "" {
			fail(reason, counted)
			return
		}
	default:
		fail(ReasonUnavailable, true)
		return
	}
	sess.pub, sess.keyID, sess.bound = pub, keyID, boundOf(c.addr)
	id, csrf, err := s.sessions.createSince(sess, now, mark)
	if errors.Is(err, errStale) {
		// The password changed while this one was being checked.
		fail(ReasonInvalid, false)
		return
	}
	if err != nil {
		s.log.Error("web session not created", "err", err)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "busy", "too many sessions, try again")
		return
	}
	s.counters.succeed(c.app, name)
	s.o.Events.Emit(events.Event{Event: events.WebLoginOK, Level: events.LevelLow, ClientIP: c.ip, Account: sess.account, Key: sess.personKey(),
		Data: map[string]any{"app": c.app, "kind": sess.kind}})
	s.touch(sess, true)
	s.learnBrowser(c, sess, browsers.PlaceConsole)
	out := Login{Session: id, CSRF: csrf, SessionInfo: s.info(c, sess, now)}
	// The answer is for the role that has just signed in.
	opened := *sess
	c.sess = &opened
	writeJSON(w, out)
}

// emergencySession checks a sign-in of the emergency administrator and
// returns its session, or the reason of the refusal and whether it counts
// as a failure; err means the password checks are busy. Secrets replaced
// by a reload while these were being checked open nothing (not counted:
// the person may have typed the old secrets right).
func (s *Server) emergencySession(ctx context.Context, c *call, name string, req *LoginRequest, now time.Time) (sess *session, reason string, counted bool, err error) {
	em := c.st.emergency
	reason, err = s.checkEmergency(ctx, c.st, name, req.Password, req.Code, now)
	switch {
	case err != nil:
		return nil, "", false, err
	case reason != "":
		return nil, reason, reason != ReasonTOTPNeighbor, nil
	}
	if cur := s.state.Load().emergency; cur == nil || cur.print != em.print {
		return nil, ReasonInvalid, false, nil
	}
	return &session{app: c.app, kind: KindEmergency, account: em.display, key: KindEmergency, role: config.RoleAdmin, ip: c.ip, agent: c.agent}, "", false, nil
}

// countFailure counts a failed sign-in and reports the locks it caused.
func (s *Server) countFailure(c *call, name string, now time.Time) []Block {
	return s.countFailureOf(c, name, "", now)
}

// countFailureOf is countFailure for the owner of the name, when it is
// known (Event.Key).
func (s *Server) countFailureOf(c *call, name, owner string, now time.Time) []Block {
	blocks := s.counters.fail(c.app, c.ip, name, c.st.lim, now)
	for _, b := range blocks {
		ev := events.Event{Event: events.WebBlocked, Level: events.LevelMedium, ClientIP: c.ip,
			Data: map[string]any{"app": b.App, "target": b.Target, "key": cleanName(b.Key), "until": b.Until.UTC().Format(time.RFC3339)}}
		if b.Target == TargetAccount {
			// The counter of an account has more than its name (accountCounter).
			account, _, _ := strings.Cut(b.Key, "/")
			ev.Account, ev.Key = cleanName(account), owner
		}
		s.o.Events.Emit(ev)
	}
	return blocks
}

// checkEmergency checks the name, the password and the code of the
// emergency administrator. The password hash is always computed, so a
// wrong name costs the same as a wrong password; the code is looked at
// only after both, so a guess never uses up a code. It returns the reason
// of a refusal ("" = accepted) or ErrBusy.
func (s *Server) checkEmergency(ctx context.Context, st *state, name, password, code string, now time.Time) (string, error) {
	em := st.emergency
	if len(password) > maxPasswordBytes {
		password = ""
	}
	passOK, err := s.verifyPassword(ctx, em.hash, []byte(password))
	if err != nil {
		return "", err
	}
	nameOK := em.owns(name)
	if !nameOK || !passOK || password == "" {
		return ReasonInvalid, nil
	}
	if err := s.checkEmergencyCode(st, code, now); err != nil {
		return codeReason(err), nil
	}
	return "", nil
}

// checkEmergencyCode accepts a code once (SPEC §19.1): nil, ErrCode or
// ErrCodeNeighbor.
func (s *Server) checkEmergencyCode(st *state, code string, now time.Time) error {
	s.emu.Lock()
	defer s.emu.Unlock()
	step, m := totp.Verify(st.emergency.secret, code, now, s.lastStep, st.tolerance)
	switch m {
	case totp.Accepted:
		s.lastStep = step
		return nil
	case totp.Neighbor:
		return ErrCodeNeighbor
	default:
		return ErrCode
	}
}

// verifyPassword runs one argon2id check in a bounded number of slots and
// feeds its duration into the floor of failed sign-ins.
func (s *Server) verifyPassword(ctx context.Context, h *profile.PasswordHash, password []byte) (bool, error) {
	wait, cancel := context.WithTimeout(ctx, hashWait)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
	case <-wait.Done():
		return false, ErrBusy
	}
	t0 := time.Now()
	ok := h.Verify(password)
	<-s.slots
	s.floor.took(time.Since(t0))
	return ok, nil
}

// pad makes a refusal take at least floor: as long as one password check,
// the longest of those the page may make. So the time tells neither a locked
// target nor an unknown kind from a wrong password, nor a name that the
// directory is asked about from one that does not exist.
func (s *Server) pad(ctx context.Context, started time.Time, floor time.Duration) {
	if rest := floor - time.Since(started); rest > 0 {
		s.o.Sleep(ctx, rest)
	}
}

func (s *Server) handleSession(w http.ResponseWriter, _ *http.Request, c *call) {
	writeJSON(w, s.info(c, c.sess, s.o.Now()))
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request, c *call) {
	s.sessions.end(c.sid)
	s.imports.drop(c.sess.csrf)
	w.WriteHeader(http.StatusNoContent)
}

// handleStepUp takes a fresh 2FA code for the session.
func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request, c *call) {
	var req StepUpRequest
	if !decode(w, r, &req) {
		return
	}
	now := s.o.Now()
	if !s.checkCode(w, c, req.Code, now) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	writeJSON(w, s.info(c, c.sess, now))
}

// checkCode checks a fresh 2FA code of the session and marks the session
// as checked now; the session gets a new identifier, which the header
// HeaderSession of the answer carries (SPEC §43.8). A wrong code counts like a failed sign-in; once the
// account is locked its sessions end, so a stolen session cannot try
// codes for long. The right code of the neighboring 30 seconds is refused
// without being counted (SPEC §43.2).
func (s *Server) checkCode(w http.ResponseWriter, c *call, code string, now time.Time) bool {
	name := sessionCounter(c.sess)
	refused := ErrCode
	end, allowed := s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	switch {
	case !allowed:
	case c.sess.kind == KindEmergency && c.st.emergency != nil:
		refused = s.checkEmergencyCode(c.st, code, now)
	case c.sess.kind == KindDirectory && s.o.Directory != nil:
		refused = s.o.Directory.AdminCode(c.sess.key, code)
	}
	if refused != nil {
		reason := ReasonStepUpInvalid
		switch {
		case !allowed:
			reason = ReasonBlocked // the code was not looked at
		case !countsCode(refused):
			reason = ReasonTOTPNeighbor
		}
		s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: c.sess.account, Key: c.sess.personKey(), Reason: reason,
			Data: map[string]any{"app": c.app, "kind": c.sess.kind}})
		if countsCode(refused) {
			s.countUser(c, name, now)
		}
		return false
	}
	id, sess, err := s.sessions.confirm(c.sid, now)
	if err != nil {
		// The session ended meanwhile, or there are no random bytes.
		s.log.Warn("the session did not take the confirmation", "account", c.sess.account, "err", err)
		return false
	}
	c.sess, c.sid = sess, sess.cur
	w.Header().Set(HeaderSession, id)
	return true
}
