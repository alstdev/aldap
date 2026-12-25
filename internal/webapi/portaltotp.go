package webapi

// This file: the 2FA of an account that signs in with the password of
// the directory (SPEC §35.4). With a link: the name and the code of the
// link, the notice, the password of the directory, the first code of the
// authenticator application. In the window of [web.portal]
// self_enroll_until: a session that only connects it.

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"aldap/internal/vault"
)

// handleTOTPLinkCheck checks the name and the code of the link and tells
// whether the person reads the notice first.
func (s *Server) handleTOTPLinkCheck(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkCheckRequest
	if !decode(w, r, &req) {
		return
	}
	var out LinkCheck
	_, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() (err error) {
		out.Notice, err = s.totpLinkNotice(r.Context(), strings.TrimSpace(req.Username), req.Link)
		return err
	})
	if ok {
		writeJSON(w, out)
	}
}

// totpLinkNotice checks the pair and returns the version of the notice
// the person reads first, 0 when none. The link is checked first, so the
// answer tells nothing about a name without the right code.
func (s *Server) totpLinkNotice(ctx context.Context, name, link string) (int, error) {
	if err := s.o.Portal.PortalTOTPLinkCheck(ctx, name, link); err != nil {
		return 0, err
	}
	_, key := s.o.Portal.PortalName(name)
	return s.noticePending(key)
}

// handleTOTPLinkStart checks the password of the directory and returns a
// new 2FA secret, once.
func (s *Server) handleTOTPLinkStart(w http.ResponseWriter, r *http.Request, c *call) {
	var req TOTPLinkStartRequest
	if !decode(w, r, &req) {
		return
	}
	var out Enrolment
	_, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() (err error) {
		name := strings.TrimSpace(req.Username)
		if s.section() != nil {
			// The notice is read before anything is kept (SPEC §27.2).
			switch n, err := s.totpLinkNotice(r.Context(), name, req.Link); {
			case err != nil:
				return err
			case n > 0:
				return ErrNoticeRequired
			}
		}
		out, err = s.o.Portal.PortalTOTPLinkStart(r.Context(), name, req.Link, bounded(req.Password))
		return err
	})
	if ok {
		writeJSON(w, out)
	}
}

// handleTOTPLinkConfirm connects the secret with its first code. Every
// web session of the account ends: it was opened without this 2FA.
func (s *Server) handleTOTPLinkConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req TOTPLinkConfirmRequest
	if !decode(w, r, &req) {
		return
	}
	key := ""
	name, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() (err error) {
		key, err = s.o.Portal.PortalTOTPLinkConfirm(r.Context(), strings.TrimSpace(req.Username), req.Link, req.Code)
		return err
	})
	if ok {
		s.counters.succeed(c.app, name)
		s.learnNetwork(c, key)
		s.endAccount(key)
		w.WriteHeader(http.StatusNoContent)
	}
}

// checkLinkOf checks the pair of a link of the user page by its purpose
// ("" or password, totp).
func (s *Server) checkLinkOf(ctx context.Context, purpose, name, link string) error {
	if purpose == vault.PurposeTOTP {
		return s.o.Portal.PortalTOTPLinkCheck(ctx, name, link)
	}
	_, err := s.o.Portal.PortalLinkCheck(ctx, name, link)
	return err
}

// handleEnrolStart returns a new 2FA secret, once, to a person who signed
// in with the password of the directory while the window is open.
func (s *Server) handleEnrolStart(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.portal(w)
	if !ok || !atSignIn(w, c) {
		return
	}
	out, err := p.PortalEnrolStart(c.sess.key, c.person())
	switch {
	case errors.Is(err, ErrRefused):
		// The window closed, or 2FA was connected meanwhile.
		s.sessions.end(c.sid)
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
	case err != nil:
		s.panelError(w, err)
	default:
		writeJSON(w, out)
	}
}

// handleEnrolConfirm connects the secret with its first code. Every
// session of the account ends: the next sign-in takes the password and a
// code.
func (s *Server) handleEnrolConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req CodeRequest
	if !decode(w, r, &req) || !atSignIn(w, c) {
		return
	}
	if s.userStep(w, c, false, func(p Portal) error { return p.PortalEnrolConfirm(c.sess.key, req.Code, c.person()) }) {
		s.endAccount(c.sess.key)
		w.WriteHeader(http.StatusNoContent)
	}
}
