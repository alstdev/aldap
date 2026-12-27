package api

// This file: the applications of the console for aldapctl app add, set,
// password, delete and export (SPEC §32.11, §33.2). The console does the
// same through the web API; the controller of the daemon serves both, so
// the checks and the permissions of the file are the same.

import (
	"context"
	"net/http"
	"strings"
)

// AppRequest creates or changes an application of the console. The name
// is given at creation only.
type AppRequest struct {
	Name         string   `json:"name,omitempty"`
	Title        string   `json:"title"`
	Listen       string   `json:"listen"`
	Base         string   `json:"base"`
	Group        string   `json:"group"`
	Filter       string   `json:"filter"`
	Attrs        []string `json:"attrs"`
	SecondFactor bool     `json:"second_factor"`
	BindDN       string   `json:"bind_dn"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people (SPEC §47.5): "own" or the code of a country, and the
	// ground of the transfer.
	DataLocation  string `json:"data_location,omitempty"`
	TransferBasis string `json:"transfer_basis,omitempty"`
}

// AppPassword is a technical password, given once: at creation and at a
// reissue.
type AppPassword struct {
	Name     string `json:"name"`
	BindDN   string `json:"bind_dn"`
	Password string `json:"password"`
}

// AppExport is an application of the console as a table of the
// configuration file.
type AppExport struct {
	Name string `json:"name"`
	TOML string `json:"toml"`
}

// AppPatch changes the values it gives of an application; nil keeps a
// value. An application of the console takes every value but the
// passwords; an application of the configuration file with
// profile.<name>.console = "edit" takes the title, the group, the 2FA
// code and, with auth = "local", the passwords (SPEC §32.11). Reset
// first returns every value the console set over an application of the
// file to the file.
type AppPatch struct {
	Title        *string   `json:"title,omitempty"`
	Listen       *string   `json:"listen,omitempty"`
	Base         *string   `json:"base,omitempty"`
	Group        *string   `json:"group,omitempty"`
	Filter       *string   `json:"filter,omitempty"`
	Attrs        *[]string `json:"attrs,omitempty"`
	SecondFactor *bool     `json:"second_factor,omitempty"`
	BindDN       *string   `json:"bind_dn,omitempty"`
	// Password, AppPassword and AppPasswordMaxAgeS are password,
	// app_password and app_password_max_age in seconds (0 = no limit).
	Password           *string `json:"password,omitempty"`
	AppPassword        *string `json:"app_password,omitempty"`
	AppPasswordMaxAgeS *int64  `json:"app_password_max_age_s,omitempty"`
	// InactiveAfter, InactiveWarning and InactiveRestore are the keys of
	// the lock for inactivity of the application as the file writes
	// them (SPEC §34.5).
	InactiveAfter   *string `json:"inactive_after,omitempty"`
	InactiveWarning *string `json:"inactive_warning,omitempty"`
	InactiveRestore *string `json:"inactive_restore,omitempty"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people (SPEC §47.5).
	DataLocation  *string `json:"data_location,omitempty"`
	TransferBasis *string `json:"transfer_basis,omitempty"`
	Reset         bool    `json:"reset,omitempty"`
}

// ConsoleApps serves the applications of the console: the controller of
// the console implements it. Every method refuses with ErrNotAllowed
// what the configuration file does not let the console do, with
// ErrNotFound an unknown application and with ErrBadRequest a value that
// fails the checks of aldap check.
type ConsoleApps interface {
	CreateApp(ctx context.Context, req AppRequest, by, ip string) (AppPassword, error)
	PatchApp(ctx context.Context, name string, req AppPatch, by, ip string) error
	DeleteApp(ctx context.Context, name, by, ip string) error
	// ReissueApp gives a new technical password; the old one stops at
	// once.
	ReissueApp(ctx context.Context, name, by, ip string) (AppPassword, error)
	ExportApp(name string) (AppExport, error)
}

func (s *Server) consoleApps(w http.ResponseWriter) (ConsoleApps, bool) {
	if s.o.Apps == nil {
		vaultError(w, ErrNoStore)
		return nil, false
	}
	return s.o.Apps, true
}

func (s *Server) handleAppCreate(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.consoleApps(w)
	if !ok {
		return
	}
	var req AppRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	out, err := a.CreateApp(r.Context(), req, c.token, c.ip)
	if err != nil {
		vaultError(w, err)
		return
	}
	// The technical password is in this answer and nowhere else.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleAppPatch(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.consoleApps(w)
	if !ok {
		return
	}
	var req AppPatch
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req == (AppPatch{}) {
		writeError(w, http.StatusBadRequest, "bad_request", "nothing to change: give a value or reset")
		return
	}
	if err := a.PatchApp(r.Context(), r.PathValue("name"), req, c.token, c.ip); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAppDelete(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.consoleApps(w)
	if !ok {
		return
	}
	if err := a.DeleteApp(r.Context(), r.PathValue("name"), c.token, c.ip); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAppReissue(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := s.consoleApps(w)
	if !ok {
		return
	}
	out, err := a.ReissueApp(r.Context(), r.PathValue("name"), c.token, c.ip)
	if err != nil {
		vaultError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAppExport(w http.ResponseWriter, r *http.Request, _ *call) {
	a, ok := s.consoleApps(w)
	if !ok {
		return
	}
	out, err := a.ExportApp(r.PathValue("name"))
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
