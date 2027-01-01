package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"aldap/internal/config"
)

// Errors of the drafts of the console (SPEC §33.6).
var (
	// ErrDraftChanged refuses to apply a draft whose values are not the
	// ones the page showed.
	ErrDraftChanged = errors.New("the draft changed: look at it again")
	// ErrDraftDiverged refuses to apply a draft with keys whose value in
	// force changed since they entered the draft.
	ErrDraftDiverged = errors.New("keys of the draft changed in the configuration since: review them")
	// ErrDraftInvalid refuses to apply a draft that fails the checks of
	// aldap check together with the configuration.
	ErrDraftInvalid = errors.New("the draft fails the checks of the configuration")
	// ErrChangeRequired refuses to apply a draft with a critical change
	// without a confirmed request of the kind change (SPEC §33.5).
	ErrChangeRequired = errors.New("a critical change applies only with a confirmed request of the kind change")
)

// DraftEntry is one key of a draft.
type DraftEntry struct {
	Key  string `json:"key"`
	Type string `json:"type"`
	// Value is the JSON text typed for the key; empty for a secret.
	Value string `json:"value,omitempty"`
	// Current is the JSON text of the value in force; empty for a secret.
	Current string `json:"current,omitempty"`
	// Origin is where the value in force comes from: file, environment,
	// console or "" for a default.
	Origin string `json:"origin,omitempty"`
	// Remove marks a key whose value of the console the draft returns to
	// the value of the file.
	Remove   bool `json:"remove,omitempty"`
	Secret   bool `json:"secret,omitempty"`
	Critical bool `json:"critical,omitempty"`
	Restart  bool `json:"restart,omitempty"`
	// Diverged marks a key whose value in force changed since it entered
	// the draft.
	Diverged bool `json:"diverged,omitempty"`
}

// DraftView is the draft of an account. Without the permission of the
// server the console sees only that it exists, how many changes it holds
// and when it changed (SPEC §33.6).
type DraftView struct {
	Exists  bool       `json:"exists"`
	Account string     `json:"account,omitempty"`
	Name    string     `json:"name,omitempty"`
	Changes int        `json:"changes"`
	Started *time.Time `json:"started,omitempty"`
	Changed *time.Time `json:"changed,omitempty"`
	// Digest names the values of the draft: the signature of the browser
	// that applies it, or asks to apply it, covers it. It is salted and
	// tells nothing about the values, so the summary keeps it.
	Digest  string       `json:"digest,omitempty"`
	Entries []DraftEntry `json:"entries,omitempty"`
	// Errors are the findings of the checks of aldap check over the
	// configuration with the draft on top.
	Errors []config.Issue `json:"errors,omitempty"`
	// Stale marks a configuration that changed since the draft started.
	Stale bool `json:"stale,omitempty"`
	// Critical marks a draft with a critical change.
	Critical bool `json:"critical,omitempty"`
	// Request is the request of the kind change the console session made
	// for this draft; the console only.
	Request *ChangeRequest `json:"request,omitempty"`
}

// ChangeRequest is what the console session sees of its request of the
// kind change.
type ChangeRequest struct {
	// State is pending, approved, rejected or invalid.
	State string `json:"state"`
	// Code is the full code, which the console shows to its session.
	Code string `json:"code"`
	// Expires is when the request and its answer disappear.
	Expires time.Time `json:"expires"`
}

// Summary keeps what the console sees without the permission of the
// server.
func (d DraftView) Summary() DraftView {
	return DraftView{Exists: d.Exists, Changes: d.Changes, Started: d.Started, Changed: d.Changed, Digest: d.Digest, Request: d.Request}
}

// KeyInfo is one key of the configuration as the page that changes it
// shows it: its value in force, where it comes from and what a change of
// it needs.
type KeyInfo struct {
	Key  string `json:"key"`
	Type string `json:"type"`
	// Value is the JSON text of the value in force; empty for a secret.
	Value    string `json:"value,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
	Critical bool   `json:"critical,omitempty"`
	Restart  bool   `json:"restart,omitempty"`
}

// DraftValue is the body of PUT /v1/web/admin/draft: one key of the
// draft of the session.
type DraftValue struct {
	Key string `json:"key"`
	// Value is the JSON text of the value.
	Value string `json:"value,omitempty"`
	// Remove returns a value of the console to the value of the file.
	Remove bool `json:"remove,omitempty"`
	// Drop takes the key out of the draft.
	Drop bool `json:"drop,omitempty"`
}

// ConsoleValue is a value of the console for a key of the configuration:
// of level 3, of a group of settings or of an application of the file.
type ConsoleValue struct {
	Key string `json:"key"`
	// Value is the JSON text; empty for a secret.
	Value  string `json:"value,omitempty"`
	Secret bool   `json:"secret,omitempty"`
	// Changed and By tell when it was set and by whom; absent where the
	// store does not keep it with the value (the log of values has it).
	Changed time.Time `json:"changed,omitzero"`
	By      string    `json:"by,omitempty"`
	// Applies is false while the value does not apply: the file or the
	// environment decides, console_read_only, a table the file no longer has
	// or a configuration that fails the checks with it.
	Applies bool `json:"applies"`
	// Level3: set with the permission of the server (SPEC §33.3): it applies
	// over the file without console_edit or console = "edit".
	Level3 bool `json:"level3,omitempty"`
	// Given is file or environment when the configuration file or the
	// environment gives the key too: it is set in two places.
	Given string `json:"given,omitempty"`
}

// ResetRequest is the body of POST /v1/console/values/reset.
type ResetRequest struct {
	Keys []string `json:"keys,omitempty"`
	// All resets every value of the console.
	All bool `json:"all,omitempty"`
	// Check asks what the reset would do: nothing is reset.
	Check bool `json:"check,omitempty"`
	// Confirm is ResetResult.Confirm: a reset that closes recipients of data
	// does nothing without it.
	Confirm string `json:"confirm,omitempty"`
}

// ResetResult names the keys a reset returned to the file or, for a check,
// would return.
type ResetResult struct {
	Keys []string `json:"keys"`
	// Closes are the recipients that get no data of people after the reset,
	// for the configuration file does not say where they keep it (SPEC
	// §47.5); Confirm confirms exactly this reset. Both only in a check.
	Closes  []ResetCloses `json:"closes,omitempty"`
	Confirm string        `json:"confirm,omitempty"`
}

// ResetCloses is a recipient of data a reset closes: Kind, Name and Problem
// are those of a Recipient, Key is the key to set.
type ResetCloses struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Problem string `json:"problem"`
	Key     string `json:"key"`
}

// ResetConfirmError asks for the confirmation of a reset that closes
// recipients of data: Check is what the reset would do.
type ResetConfirmError struct{ Check ResetResult }

func (e *ResetConfirmError) Error() string {
	names := make([]string, 0, len(e.Check.Closes))
	for i := range e.Check.Closes {
		names = append(names, e.Check.Closes[i].Name)
	}
	return "nothing is reset: these recipients of data would get none, for the configuration file does not say where they keep it: " + strings.Join(names, ", ") + "; confirm this list"
}

// Drafts answers the drafts and the values of the console on the IPC
// socket only (SPEC §33.6, §33.9).
type Drafts interface {
	// DraftList lists the drafts without their values.
	DraftList() ([]DraftView, error)
	// DraftShow shows the draft of an account, by key or name, without
	// the values of secrets.
	DraftShow(account string) (DraftView, error)
	// DraftDelete removes the draft of an account.
	DraftDelete(account, by string) error
	// ConsoleValues lists the values of the console without the values
	// of secrets.
	ConsoleValues() ([]ConsoleValue, error)
	// ResetConsoleValues returns the keys, or every key with all, to the
	// values of the file; a check only tells what that would do. A reset
	// that closes recipients of data without its confirmation is a
	// *ResetConfirmError and changes nothing.
	ResetConsoleValues(req ResetRequest, by string) (ResetResult, error)
}

// draftError maps the errors of the drafts to HTTP answers.
func draftError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDraftChanged):
		writeError(w, http.StatusConflict, "draft_changed", err.Error())
	case errors.Is(err, ErrDraftDiverged):
		writeError(w, http.StatusConflict, "draft_diverged", err.Error())
	case errors.Is(err, ErrDraftInvalid):
		writeError(w, http.StatusConflict, "draft_invalid", err.Error())
	case errors.Is(err, ErrChangeRequired):
		writeError(w, http.StatusConflict, "change_required", err.Error())
	default:
		vaultError(w, err)
	}
}

func (s *Server) drafts(w http.ResponseWriter) (Drafts, bool) {
	if s.o.Drafts == nil {
		writeError(w, http.StatusNotFound, "no_store", ErrNoStore.Error())
		return nil, false
	}
	return s.o.Drafts, true
}

func (s *Server) handleDrafts(w http.ResponseWriter, _ *http.Request, _ *call) {
	d, ok := s.drafts(w)
	if !ok {
		return
	}
	out, err := d.DraftList()
	if err != nil {
		draftError(w, err)
		return
	}
	if out == nil {
		out = []DraftView{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDraft(w http.ResponseWriter, r *http.Request, _ *call) {
	d, ok := s.drafts(w)
	if !ok {
		return
	}
	out, err := d.DraftShow(r.PathValue("account"))
	if err != nil {
		draftError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDraftDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.drafts(w)
	if !ok {
		return
	}
	if err := d.DraftDelete(r.PathValue("account"), c.token); err != nil {
		draftError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleConsoleValues(w http.ResponseWriter, _ *http.Request, _ *call) {
	d, ok := s.drafts(w)
	if !ok {
		return
	}
	out, err := d.ConsoleValues()
	if err != nil {
		draftError(w, err)
		return
	}
	if out == nil {
		out = []ConsoleValue{}
	}
	writeJSON(w, http.StatusOK, out)
}

// resetConfirm is the answer to a reset that closes recipients of data and
// came without its confirmation.
type resetConfirm struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	ResetResult
}

func (s *Server) handleConsoleReset(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.drafts(w)
	if !ok {
		return
	}
	var req ResetRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	keys := make([]string, 0, len(req.Keys))
	for _, k := range req.Keys {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	if req.All == (len(keys) > 0) {
		draftError(w, errors.Join(ErrBadRequest, errors.New("name the keys or all, not both")))
		return
	}
	req.Keys = keys
	out, err := d.ResetConsoleValues(req, c.token)
	if ce := (*ResetConfirmError)(nil); errors.As(err, &ce) {
		writeJSON(w, http.StatusConflict, resetConfirm{Error: ce.Error(), Code: "confirm", ResetResult: ce.Check})
		return
	}
	if err != nil {
		draftError(w, err)
		return
	}
	if out.Keys == nil {
		out.Keys = []string{}
	}
	writeJSON(w, http.StatusOK, out)
}
