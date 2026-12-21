package webapi

// This file: the steps of a link for connecting 2FA to an account that
// signs in with the password of the directory (SPEC §35.4): the name and
// the code of the link, the notice, the password of the directory, the
// first code of the authenticator application.

import (
	"context"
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
	_, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.userName, func() (err error) {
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
	_, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.userName, func() (err error) {
		name := strings.TrimSpace(req.Username)
		if s.o.Privacy != nil {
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

// handleTOTPLinkConfirm connects the secret with its first code.
func (s *Server) handleTOTPLinkConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req TOTPLinkConfirmRequest
	if !decode(w, r, &req) {
		return
	}
	name, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.userName, func() error {
		_, err := s.o.Portal.PortalTOTPLinkConfirm(r.Context(), strings.TrimSpace(req.Username), req.Link, req.Code)
		return err
	})
	if ok {
		s.counters.succeed(c.app, name)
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
