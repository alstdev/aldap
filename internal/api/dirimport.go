package api

// This file: the import of a file, or of the server of [migration], into
// the own directory (SPEC §26.1, §26.2): a check, then the import of
// exactly what the check reported.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"aldap/internal/directory"
	"aldap/internal/migrate"
)

// Importer imports files and the server of [migration] into the own
// directory (internal/migrate).
type Importer interface {
	Check(ctx context.Context, data []byte, o migrate.Options, by string) (migrate.Result, error)
	Apply(ctx context.Context, data []byte, o migrate.Options, by, confirm string) (migrate.Result, error)
}

// importRefusal is the answer to an import whose confirmation does not
// hold or whose check changed: the new check to confirm.
type importRefusal struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	migrate.Result
}

// formatError is the answer to a file that does not parse.
type formatError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	Line  int    `json:"line"`
}

// maxConfirm bounds the confirm parameter.
const maxConfirm = 256

func (s *Server) handleDirImport(w http.ResponseWriter, r *http.Request, c *call) {
	if _, ok := s.dir(w, c); !ok {
		return
	}
	im := s.o.Importer
	if im == nil {
		writeError(w, http.StatusNotFound, "not_standalone", ErrNotStandalone.Error())
		return
	}
	q := r.URL.Query()
	o := migrate.Options{Format: q.Get("format"), Unit: q.Get("unit"), Guarded: !c.admin, Caller: directory.Caller{IP: c.ip}}
	switch o.Format {
	case migrate.FormatLDIF, migrate.FormatCSV, migrate.FormatLDAP:
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "format is ldif, csv or ldap")
		return
	}
	if len(o.Unit) > maxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "unit is the entryUUID of a unit")
		return
	}
	update, err := boolParam(r, "update")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	o.Update = update
	apply, err := boolParam(r, "apply")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	confirm := q.Get("confirm")
	if len(confirm) > maxConfirm {
		writeError(w, http.StatusBadRequest, "bad_request", "confirm is the confirmation of a check")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, migrate.MaxFile))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("the file exceeds %d bytes", migrate.MaxFile))
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "bad_request", "the file could not be read")
		return
	}
	var res migrate.Result
	if apply {
		res, err = im.Apply(r.Context(), data, o, c.token, confirm)
	} else {
		res, err = im.Check(r.Context(), data, o, c.token)
	}
	var pe *migrate.ParseError
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, res)
	case errors.Is(err, migrate.ErrConfirm):
		writeJSON(w, http.StatusConflict, importRefusal{Error: err.Error(), Code: "confirm", Result: res})
	case errors.Is(err, migrate.ErrChanged):
		writeJSON(w, http.StatusConflict, importRefusal{Error: err.Error(), Code: "changed", Result: res})
	case errors.As(err, &pe):
		writeJSON(w, http.StatusBadRequest, formatError{Error: err.Error(), Code: "format", Line: pe.Line})
	case errors.Is(err, migrate.ErrTooMuch):
		writeError(w, http.StatusUnprocessableEntity, "too_many", err.Error())
	case errors.Is(err, migrate.ErrNoSource):
		writeError(w, http.StatusConflict, "no_source", err.Error())
	case errors.Is(err, migrate.ErrSourceOptions):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, migrate.ErrSource):
		writeError(w, http.StatusBadGateway, "source_unavailable", err.Error())
	default:
		dirError(w, err)
	}
}

// handleCaptureSet keeps the end of keeping passwords at sign-in in the
// store: it takes precedence over migration.capture_until (SPEC §26.3).
func (s *Server) handleCaptureSet(w http.ResponseWriter, r *http.Request, c *call) {
	if s.o.Capture == nil {
		writeError(w, http.StatusNotFound, "not_standalone", ErrNotStandalone.Error())
		return
	}
	var req struct {
		Until *time.Time `json:"until"`
	}
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.Until == nil || req.Until.IsZero() {
		writeError(w, http.StatusBadRequest, "bad_request", "until is required")
		return
	}
	s.setCapture(w, c, req.Until)
}

// handleCaptureReset returns the end of keeping passwords at sign-in to
// migration.capture_until.
func (s *Server) handleCaptureReset(w http.ResponseWriter, _ *http.Request, c *call) {
	if s.o.Capture == nil {
		writeError(w, http.StatusNotFound, "not_standalone", ErrNotStandalone.Error())
		return
	}
	s.setCapture(w, c, nil)
}

func (s *Server) setCapture(w http.ResponseWriter, c *call, until *time.Time) {
	if err := s.o.Capture(until, c.token, c.ip); err != nil {
		switch {
		case errors.Is(err, migrate.ErrNoSource):
			writeError(w, http.StatusConflict, "no_source", err.Error())
			return
		case errors.Is(err, ErrChangeRequired):
			writeError(w, http.StatusConflict, "change_required", err.Error())
			return
		}
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
