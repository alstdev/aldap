package webapi

// This file: the sign-in history in the console (SPEC §38.5): the
// selection of the page of events and its export to a file.

import (
	"net/http"
	"net/url"

	"aldap/internal/api"
	"aldap/internal/events"
)

// ActionSigninExport is the admin_action of an export of sign-ins; its
// target is the account of a selection by a person, else empty.
const ActionSigninExport = "signin_export"

// SigninExportLimit bounds the records of one export.
const SigninExportLimit = 10000

// SigninList is the answer of a selection of sign-ins.
type SigninList struct {
	// Source is where the records come from: api.EventsFromHistory, the
	// history kept in the store, or api.EventsFromBuffer, the recent
	// events in memory.
	Source  string          `json:"source"`
	Records []events.Record `json:"records"`
}

// SigninExportRequest exports a selection of sign-ins with a fresh 2FA
// code; the fields of the selection are those of GET sign-ins.
type SigninExportRequest struct {
	Account string `json:"account,omitempty"`
	Address string `json:"address,omitempty"`
	App     string `json:"app,omitempty"`
	Result  string `json:"result,omitempty"`
	Since   string `json:"since,omitempty"`
	Until   string `json:"until,omitempty"`
	Code    string `json:"code"`
}

// values writes the selection of the request as query parameters.
func (r *SigninExportRequest) values() url.Values {
	v := url.Values{}
	for k, s := range map[string]string{"account": r.Account, "address": r.Address, "app": r.App, "result": r.Result, "since": r.Since, "until": r.Until} {
		if s != "" {
			v.Set(k, s)
		}
	}
	return v
}

func (s *Server) handleSignins(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q, _, msg := api.ParseSigninQuery(r.URL.Query(), s.o.Now())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if q.Limit, ok = intParam(w, r, "limit", DefaultEventLimit, MaxEventLimit); !ok {
		return
	}
	if c.lowerRole() {
		q.Keep = s.personEvent(c.seesWeakness())
	}
	out, err := p.SignIns(r.Context(), q, false)
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleSigninExport(w http.ResponseWriter, r *http.Request, c *call) {
	var req SigninExportRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q, _, msg := api.ParseSigninQuery(req.values(), s.o.Now())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	q.Limit = SigninExportLimit
	out, err := p.SignIns(r.Context(), q, true)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionSigninExport, req.Account)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}
