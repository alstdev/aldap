package webapi

import (
	"net/http"
	"strconv"
	"time"

	"aldap/internal/diag"
)

// ActionDiagnosticsDownload is the admin_action of a diagnostic bundle
// downloaded in the console.
const ActionDiagnosticsDownload = "diagnostics_download"

// WhatDiagnostics names a diagnostic bundle in the log of actions with
// personal data.
const WhatDiagnostics = "diagnostics"

// handleDiagnostics sends the diagnostic bundle of aldapctl bundle: the
// configuration without secrets, the last events, the versions, the
// health, the upstream servers, the profiles and the metrics. The people
// the events name are written into the log first.
func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	b, err := p.Diagnostics(r.Context(), diag.MaxEvents)
	if err != nil {
		s.panelError(w, err)
		return
	}
	now := s.o.Now()
	man := diag.Manifest{Format: diag.Format, Created: now.UTC().Format(time.RFC3339), Aldap: s.o.Version, Transport: diag.TransportConsole, Errors: b.Errors}
	data, err := diag.Write(b.Files, man, "", now)
	if err != nil {
		s.log.Warn("diagnostic bundle not packed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the diagnostic bundle could not be packed")
		return
	}
	if err := p.DiagnosticsPeople(r.Context(), b.Records); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionDiagnosticsDownload, "")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+diag.FileName+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck // the client may be gone
}
