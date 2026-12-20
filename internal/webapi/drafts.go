package webapi

// This file: the draft of the console and the values of the console over
// keys of the configuration file (SPEC §33.6). Every administrator of the
// role admin has one draft, kept in the store by the core: saving needs
// no permission of the server, and without one the console learns only
// that the draft exists, how many changes it holds and when it changed.
// Applying needs the permission, a fresh 2FA code and the signature of
// the browser over the digest of the draft; deleting needs a fresh 2FA
// code.

import (
	"context"
	"errors"
	"net/http"

	"aldap/internal/api"
)

// actionApply is the action the browser signs to apply a draft; the
// digest is the digest of the draft.
const actionApply = "apply"

// Actions of admin_action for the draft.
const (
	ActionDraftDelete = "draft_delete"
	ActionDraftReview = "draft_review"
)

// Drafts is the draft of each administrator and the values of the
// console (SPEC §33.6). account is the key of the account of a session.
type Drafts interface {
	// ConfigKey describes a key the console can set.
	ConfigKey(key string) (api.KeyInfo, error)
	// Draft returns the draft of account, whole.
	Draft(account string) (api.DraftView, error)
	// SaveDraft puts one key into the draft of account, made by name.
	SaveDraft(account, name string, v api.DraftValue) (api.DraftView, error)
	// DeleteDraft removes the draft of account.
	DeleteDraft(account string) error
	// ReviewDraft takes the values in force of the keys that changed
	// since they entered the draft as the new base of the draft.
	ReviewDraft(account string) (api.DraftView, error)
	// ApplyDraft applies the draft of account whose digest is digest and
	// returns the keys it changed.
	ApplyDraft(ctx context.Context, account, digest, by, ip string) (DraftApplied, error)
	// ResetValue returns the value of key to the value of the file.
	ResetValue(ctx context.Context, key, by, ip string) error
}

// DraftApplied is the answer to applying a draft.
type DraftApplied struct {
	// Keys are the keys the draft changed.
	Keys []string `json:"keys"`
	// Restart are the keys that apply after a restart of the core.
	Restart []string `json:"restart"`
}

// DraftApply is the body of POST /v1/web/admin/draft/apply: the digest of
// the draft the page showed and the signature of the browser over a
// challenge that names it (action "apply").
type DraftApply struct {
	Digest string `json:"digest"`
	ActionProof
}

// ValueReset is the body of POST /v1/web/admin/config/reset.
type ValueReset struct {
	Key string `json:"key"`
}

func (s *Server) drafts(w http.ResponseWriter) (Drafts, bool) {
	if s.o.Drafts == nil {
		writeError(w, http.StatusConflict, "no_store", api.ErrNoStore.Error())
		return nil, false
	}
	return s.o.Drafts, true
}

// draftOut keeps what the session may see of a draft: the whole draft
// with the permission of the server, the summary without it.
func (s *Server) draftOut(c *call, d api.DraftView) api.DraftView {
	if !c.sess.permitted(s.o.Now()) {
		return d.Summary()
	}
	for i := range d.Entries {
		if d.Entries[i].Secret {
			d.Entries[i].Value, d.Entries[i].Current = "", ""
		}
	}
	return d
}

func (s *Server) handleConfigKey(w http.ResponseWriter, r *http.Request, _ *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	out, err := dr.ConfigKey(r.URL.Query().Get("key"))
	if err != nil {
		s.draftError(w, err)
		return
	}
	if out.Secret {
		out.Value = ""
	}
	writeJSON(w, out)
}

func (s *Server) handleDraft(w http.ResponseWriter, _ *http.Request, c *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	out, err := dr.Draft(c.sess.key)
	if err != nil {
		s.draftError(w, err)
		return
	}
	writeJSON(w, s.draftOut(c, out))
}

func (s *Server) handleDraftSave(w http.ResponseWriter, r *http.Request, c *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	var req api.DraftValue
	if !decode(w, r, &req) {
		return
	}
	out, err := dr.SaveDraft(c.sess.key, c.sess.account, req)
	if err != nil {
		s.draftError(w, err)
		return
	}
	writeJSON(w, s.draftOut(c, out))
}

func (s *Server) handleDraftDelete(w http.ResponseWriter, _ *http.Request, c *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	if err := dr.DeleteDraft(c.sess.key); err != nil {
		s.draftError(w, err)
		return
	}
	s.action(c, ActionDraftDelete, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDraftReview(w http.ResponseWriter, _ *http.Request, c *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	out, err := dr.ReviewDraft(c.sess.key)
	if err != nil {
		s.draftError(w, err)
		return
	}
	s.action(c, ActionDraftReview, "")
	writeJSON(w, s.draftOut(c, out))
}

func (s *Server) handleDraftApply(w http.ResponseWriter, r *http.Request, c *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	var req DraftApply
	if !decode(w, r, &req) {
		return
	}
	if req.Digest == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "digest is required")
		return
	}
	if err := s.checkAction(c, actionApply, req.Digest, req.ActionProof); err != nil {
		s.actionRefused(w, err)
		return
	}
	out, err := dr.ApplyDraft(r.Context(), c.sess.key, req.Digest, c.sess.account, c.ip)
	if err != nil {
		s.draftError(w, err)
		return
	}
	if out.Restart == nil {
		out.Restart = []string{}
	}
	writeJSON(w, out)
}

func (s *Server) handleValueReset(w http.ResponseWriter, r *http.Request, c *call) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	var req ValueReset
	if !decode(w, r, &req) {
		return
	}
	if err := dr.ResetValue(r.Context(), req.Key, c.sess.account, c.ip); err != nil {
		s.draftError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// draftError maps the errors of the drafts.
func (s *Server) draftError(w http.ResponseWriter, err error) {
	code := ""
	switch {
	case errors.Is(err, api.ErrDraftChanged):
		code = "draft_changed"
	case errors.Is(err, api.ErrDraftDiverged):
		code = "draft_diverged"
	case errors.Is(err, api.ErrDraftInvalid):
		code = "draft_invalid"
	case errors.Is(err, api.ErrChangeRequired):
		code = "change_required"
	}
	if code != "" {
		writeError(w, http.StatusConflict, code, err.Error())
		return
	}
	s.panelError(w, err)
}
