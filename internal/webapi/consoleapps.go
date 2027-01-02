package webapi

// This file: the applications of the console and the values the console
// keeps that do not apply (SPEC §32.11).

import (
	"context"
	"net/http"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/appstore"
)

// Admin actions of the applications of the console (SPEC §32.11).
const (
	ActionAppCreate   = "app_create"
	ActionAppUpdate   = "app_update"
	ActionAppEdit     = "app_edit"
	ActionAppDelete   = "app_delete"
	ActionAppPassword = "app_password"
	ActionNoticeClose = "notice_close"
	ActionNoticeReset = "notice_reset"
)

// Origins of an application.
const (
	OriginFile    = "file"
	OriginConsole = "console"
)

// Kinds of a value that does not apply.
const (
	// UnappliedGroup: values of a group of settings while the console only
	// shows (console_read_only).
	UnappliedGroup = "group"
	// UnappliedTwice: values of keys that the file or the environment gives
	// too, which decides.
	UnappliedTwice = "twice"
	// UnappliedUnknown: values of keys there are no more, or only the file
	// sets: a former version saved them.
	UnappliedUnknown = "unknown"
	// UnappliedTransition: an end of the transition period of an
	// application: one that the file or the environment gives too (File and
	// Stored are the two ends), or one while the console only shows or may
	// not have applications.
	UnappliedTransition = "transition"
	// UnappliedEdit: values over an application of the file while the
	// console only shows, or its choice of who may sign in without the
	// permission of the file.
	UnappliedEdit = "edit"
	// UnappliedApp: an application of the console while console_apps
	// does not allow them.
	UnappliedApp = "app"
	// UnappliedAppName: an application of the console whose name the
	// configuration file now uses.
	UnappliedAppName = "app_name"
	// UnappliedAppListen: an application of the console whose address is
	// no longer in console_listen.
	UnappliedAppListen = "app_listen"
	// UnappliedInvalid: together with the configuration file the values
	// of the console fail the checks of aldap check.
	UnappliedInvalid = "invalid"
	// UnappliedLocked: the store is locked, so no value of the console
	// applies until it opens (SPEC §33.6).
	UnappliedLocked = "locked"
	// UnappliedPlaintext: the values for the sinks of events and for the
	// notification channels are left out: one sends without encryption to
	// another host and does not allow it (SPEC §42.9). The others apply.
	UnappliedPlaintext = "plaintext"
	// UnappliedAPIAddress: an address of the API the core could not open
	// at its start is left out (SPEC §33.6). The others apply.
	UnappliedAPIAddress = "api_address"
	// UnappliedAPIClosed: the certificate of the API, the CA of its clients
	// or its address cannot be used, so the API is not open on TCP
	// (SPEC §33.6).
	UnappliedAPIClosed = "api_closed"
)

// ConsoleInfo is what the configuration file lets the console change and
// the values the console keeps that do not apply.
type ConsoleInfo struct {
	// Apps: the console may create applications.
	Apps bool `json:"apps"`
	// Groups are the groups of settings the console may change.
	Groups []string `json:"groups"`
	// ReadOnly: [web.admin] console_read_only forbids every change.
	ReadOnly bool `json:"read_only"`
	// Notice lists the values that do not apply while an administrator
	// has not closed it; absent otherwise.
	Notice *ConsoleNotice `json:"notice,omitempty"`
}

// ConsoleNotice is the pinned notice of the console.
type ConsoleNotice struct {
	Items []Unapplied `json:"items"`
	// Fingerprint names the set; closing the notice closes this set only.
	Fingerprint string `json:"fingerprint"`
}

// Unapplied is a value kept in the store that does not apply.
type Unapplied struct {
	Kind    string `json:"kind"`
	Group   string `json:"group,omitempty"`
	Profile string `json:"profile,omitempty"`
	// Key is the setting of the configuration file that lets the value
	// apply; with ReadOnly it is the setting to remove. Value is what to
	// add to the list Key names (kinds group and app_listen), or the command
	// that removes the values (kind unknown).
	Key      string `json:"key,omitempty"`
	Value    string `json:"value,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
	// Origin is what decides instead (kinds twice and transition): file or
	// environment. Keys are the keys of the kinds twice and unknown.
	Origin string   `json:"origin,omitempty"`
	Keys   []string `json:"keys,omitempty"`
	// File and Stored are the ends of the kind transition: the one in force
	// and the one kept in the store.
	File   *time.Time `json:"file,omitempty"`
	Stored *time.Time `json:"stored,omitempty"`
	// Detail is the error of the checks (kind invalid).
	Detail string `json:"detail,omitempty"`
}

// NoticeCloseRequest closes the notice of one set of values, or takes out
// of the store those of them that are set in two places.
type NoticeCloseRequest struct {
	Fingerprint string `json:"fingerprint"`
}

// ConsoleApp is an application created in the console; the technical
// password is never in it.
type ConsoleApp = appstore.App

// AppRequest creates or changes an application of the console; the
// API of the core takes the same for aldapctl app add.
type AppRequest = api.AppRequest

// AppPassword is a technical password, given once: at creation and at a
// reissue.
type AppPassword = api.AppPassword

// AppValues are the values the console changes over an application of
// the file; nil: not set.
type AppValues struct {
	Title        *string `json:"title,omitempty"`
	Group        *string `json:"group,omitempty"`
	SecondFactor *bool   `json:"second_factor,omitempty"`
	// Password, AppPassword and AppPasswordMaxAgeS are the passwords an
	// application with auth = "local" takes (SPEC §31.2, §31.9):
	// password, app_password and app_password_max_age in seconds (0 = no
	// limit).
	Password           *string `json:"password,omitempty"`
	AppPassword        *string `json:"app_password,omitempty"`
	AppPasswordMaxAgeS *int64  `json:"app_password_max_age_s,omitempty"`
	// InactiveAfter, InactiveWarning and InactiveRestore are the keys of
	// the lock for inactivity of the application (SPEC §34.5) as the
	// file writes them: empty (the value of [vault.policy]), off or a
	// duration such as "720h"; self or admin.
	InactiveAfter   *string `json:"inactive_after,omitempty"`
	InactiveWarning *string `json:"inactive_warning,omitempty"`
	InactiveRestore *string `json:"inactive_restore,omitempty"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people (SPEC §47.5).
	DataLocation  *string `json:"data_location,omitempty"`
	TransferBasis *string `json:"transfer_basis,omitempty"`
}

// EditRequest sets the values of the console over an application of the
// file; nil returns the value of the file.
type EditRequest = AppValues

// AppConsole is what the console may do with an application.
type AppConsole struct {
	Origin string `json:"origin"`
	// Editable: the console may change the application now.
	Editable bool `json:"editable"`
	// Key is the setting of the configuration file that would let the
	// console change it; ReadOnly: the setting to remove.
	Key      string `json:"key,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
	// App is the application of the console (origin console).
	App *ConsoleApp `json:"app,omitempty"`
	// File holds the values of the file and Stored those the console set
	// over them (origin file).
	File   *AppValues `json:"file,omitempty"`
	Stored *AppValues `json:"stored,omitempty"`
	// GroupFixed: the filter of the file names several groups or one
	// inside OR or NOT; the console does not change the group.
	GroupFixed bool `json:"group_fixed,omitempty"`
	// SecretInFile: the technical password is set in the configuration
	// file; the console never changes it.
	SecretInFile bool `json:"secret_in_file,omitempty"`
	// Listen lists the addresses the application may take (origin
	// console): its own and the free ones of console_listen.
	Listen []string `json:"listen,omitempty"`
	// TOTP: the application may ask for a 2FA code: it checks own
	// passwords, or the file has what a code before a password of the
	// directory needs (SPEC §35.1).
	TOTP bool `json:"totp"`
	// SecondFactor is second_factor of the file (origin file): what the
	// application asks for while the console leaves it on.
	SecondFactor string `json:"second_factor,omitempty"`
	// Passwords: the application checks the passwords itself (auth =
	// "local"); the console may set which passwords it takes.
	Passwords bool `json:"passwords,omitempty"`
	// Inactivity: the application takes the keys of the lock for
	// inactivity (SPEC §34.5): mode = proxy in vault or standalone.
	Inactivity bool `json:"inactivity,omitempty"`
	// Recipient: the application gets data of people (mode = proxy), so it
	// has a place (SPEC §47.5).
	Recipient bool `json:"recipient,omitempty"`
}

// AppForm is what the form of a new application offers.
type AppForm struct {
	// Listen are the free addresses of console_listen.
	Listen []string `json:"listen"`
	// TOTP: a 2FA code may be asked for.
	TOTP bool `json:"totp"`
	// Place: the application needs a place of the data of people (SPEC
	// §47.5).
	Place bool `json:"place,omitempty"`
}

// AppExport is an application of the console as a table of the
// configuration file.
type AppExport = api.AppExport

// Consoles is what the daemon provides for the applications of the
// console; the Panel implements it.
type Consoles interface {
	// Console reports what the configuration file lets the console
	// change and the values kept that do not apply.
	Console() ConsoleInfo
	// CloseNotice closes the notice of the set fingerprint names.
	CloseNotice(fingerprint, by string) error
	// ResetNotice takes out of the store the values of that set which the
	// file or the environment gives too, and decides.
	ResetNotice(fingerprint, by, ip string) error
	AppForm() (AppForm, error)
	CreateApp(ctx context.Context, req AppRequest, by, ip string) (AppPassword, error)
	UpdateApp(ctx context.Context, name string, req AppRequest, by, ip string) (App, error)
	EditApp(ctx context.Context, name string, req EditRequest, by, ip string) (App, error)
	DeleteApp(ctx context.Context, name, by, ip string) error
	ReissueApp(ctx context.Context, name, by, ip string) (AppPassword, error)
	ExportApp(name string) (AppExport, error)
}

func (s *Server) handleNoticeClose(w http.ResponseWriter, r *http.Request, c *call) {
	s.notice(w, r, c, ActionNoticeClose, func(p Panel, fp string) error { return p.CloseNotice(fp, c.sess.account) })
}

func (s *Server) handleNoticeReset(w http.ResponseWriter, r *http.Request, c *call) {
	s.notice(w, r, c, ActionNoticeReset, func(p Panel, fp string) error { return p.ResetNotice(fp, c.sess.account, c.ip) })
}

// notice does one action with the notice of the set the request names.
func (s *Server) notice(w http.ResponseWriter, r *http.Request, c *call, action string, do func(p Panel, fp string) error) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req NoticeCloseRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Fingerprint == "" || len(req.Fingerprint) > 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "fingerprint is required")
		return
	}
	if err := do(p, req.Fingerprint); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, action, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAppForm(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.AppForm()
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleAppCreate(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req AppRequest
	if !decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	out, err := p.CreateApp(r.Context(), req, c.sess.account, c.ip)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppCreate, out.Name)
	writeJSONStatus(w, http.StatusCreated, out)
}

func (s *Server) handleAppUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req AppRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Name != "" && req.Name != c.params["profile"] {
		writeError(w, http.StatusBadRequest, "bad_request", "the name of an application does not change")
		return
	}
	out, err := p.UpdateApp(r.Context(), c.params["profile"], req, c.sess.account, c.ip)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppUpdate, out.Name)
	writeJSON(w, out)
}

func (s *Server) handleAppEdit(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req EditRequest
	if !decode(w, r, &req) {
		return
	}
	out, err := p.EditApp(r.Context(), c.params["profile"], req, c.sess.account, c.ip)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppEdit, out.Name)
	writeJSON(w, out)
}

func (s *Server) handleAppDelete(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	name := c.params["profile"]
	if err := p.DeleteApp(r.Context(), name, c.sess.account, c.ip); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppDelete, name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAppPassword(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.ReissueApp(r.Context(), c.params["profile"], c.sess.account, c.ip)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppPassword, out.Name)
	writeJSON(w, out)
}

func (s *Server) handleAppExport(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.ExportApp(c.params["profile"])
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

// FieldConfig names a refusal of values that are valid on their own but
// not together with the configuration file.
const FieldConfig = "config"

// FieldError is a refused value of a change of the console: Field names
// its key in the request, or FieldConfig. Err wraps api.ErrBadRequest.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Err.Error() }

// Unwrap returns the cause.
func (e *FieldError) Unwrap() error { return e.Err }
