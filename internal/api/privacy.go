package api

// This file: /v1/privacy, the personal data section (SPEC §27) for
// aldapctl privacy: the notice and the settings of [privacy] kept in the
// store.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
)

// Privacy serves the personal data section (nil without a store).
// Without the section /v1/privacy answers 404 not_vault. Its errors wrap
// the sentinels of internal/privacy and of this package.
type Privacy interface {
	// NoticeAdmin returns the state of the notice.
	NoticeAdmin(ctx context.Context) (PrivacyNotice, error)
	// SetNoticeDraft keeps the texts of the administrator.
	SetNoticeDraft(t privacy.Texts) error
	// PublishNotice publishes the draft as version n, the next one.
	PublishNotice(ctx context.Context, by string, n int) (privacy.VersionInfo, error)
	// Acknowledgements exports the records of one version or of one
	// person as CSV with the number of rows.
	Acknowledgements(ctx context.Context, version int, account string) ([]byte, int, error)
	// NoticeUnreadCSV exports the people with access who have not read the
	// notice in force as CSV with the number of rows (SPEC §47.7);
	// privacy.ErrNoNotice before the first version.
	NoticeUnreadCSV(ctx context.Context) ([]byte, int, error)
	// NoticeFile returns the version in force as an HTML file in lang with
	// its number (SPEC §47.4).
	NoticeFile(lang string) ([]byte, int, error)
	// PrivacySettings returns the settings of [privacy].
	PrivacySettings() (PrivacySettings, error)
	// SetPrivacySettings replaces the values kept in the store (an absent
	// value goes back to the configuration) and names the changed keys.
	SetPrivacySettings(o privacy.TermsOverride, by, ip string) (PrivacySettings, []string, error)
	// DataRequests lists the requests of one state (RequestsOpen or
	// RequestsClosed), the newest first.
	DataRequests(ctx context.Context, state string) (DataRequests, error)
	// DataRequest returns one request.
	DataRequest(ctx context.Context, id string) (DataRequest, error)
	// RegisterRequest records a written request.
	RegisterRequest(ctx context.Context, in DataRequestNew, by string) (DataRequest, error)
	// CloseRequest records the decision on a request.
	CloseRequest(ctx context.Context, id string, in DataRequestClose, by string) (DataRequest, error)
	// FormCopy forms the copy of data of an open request for a copy in
	// lang and closes the request (SPEC §27.3).
	FormCopy(ctx context.Context, id, lang, by string) (DataRequest, error)
	// CopyFile returns the kept copy of a written request; every download
	// is an entry of the log. privacy.ErrNoCopy without one.
	CopyFile(ctx context.Context, id, by string) ([]byte, error)
	// PlannedDeletion returns the steps of the next 7 days, those already
	// due and a held pass (SPEC §27.5).
	PlannedDeletion(ctx context.Context) (privacy.PlannedView, error)
	// PostponeDeletion puts off the next step of the account key id.
	PostponeDeletion(ctx context.Context, id string, in PlannedPostpone, by string) (privacy.Planned, error)
	// ConfirmHeldDeletion runs the held pass whose list token names;
	// privacy.ErrHeldChanged when that list is no longer held.
	ConfirmHeldDeletion(ctx context.Context, token, by string) (HeldResult, error)
	// Breaches returns the journal of data breaches (SPEC §27.10).
	Breaches(ctx context.Context) (Breaches, error)
	// Breach returns one record of the journal.
	Breach(ctx context.Context, id string) (privacy.Breach, error)
	// CreateBreach records a breach.
	CreateBreach(ctx context.Context, f privacy.BreachFacts, by string) (privacy.Breach, error)
	// PatchBreach changes a breach and closes it when the patch has a
	// summary.
	PatchBreach(ctx context.Context, id string, p BreachPatch, by string) (privacy.Breach, error)
	// Register builds the register of processing in lang and records the
	// export (SPEC §27.7).
	Register(ctx context.Context, lang, by string) ([]byte, error)
	// Compliance returns the items of the compliance page (SPEC §27.8).
	Compliance(ctx context.Context) (Compliance, error)
	// MarkBackup records that the administrator made sure the store is
	// backed up.
	MarkBackup(ctx context.Context, by string) (privacy.Mark, error)
	// Recipients returns who the settings in force give data of people to and
	// where (SPEC §47.5).
	Recipients(ctx context.Context) (Recipients, error)
}

// PrivacyNotice is the state of the notice.
type PrivacyNotice struct {
	privacy.NoticeState
	// Versions lists the published versions, the newest first.
	Versions []privacy.VersionInfo `json:"versions"`
	// URL is the address of the user page, to send to people: it shows the
	// notice after the sign-in (SPEC §47.7). Empty without
	// web.portal.base_url.
	URL string `json:"url,omitempty"`
}

// PrivacyTerms are the values of [privacy] (SPEC §29.4).
type PrivacyTerms struct {
	ControllerName    string `json:"controller_name"`
	ControllerAddress string `json:"controller_address"`
	Contact           string `json:"contact"`
	// Days holds the numbers keyed as config.PrivacyRanges.
	Days map[string]int `json:"days"`
}

// PrivacyRange is the allowed range of a number of [privacy].
type PrivacyRange struct {
	Key string `json:"key"`
	Min int    `json:"min"`
	Max int    `json:"max"`
}

// PrivacySettings are the settings of personal data with where each value
// comes from.
type PrivacySettings struct {
	Configured PrivacyTerms          `json:"configured"`
	Stored     privacy.TermsOverride `json:"stored"`
	Effective  PrivacyTerms          `json:"effective"`
	Ranges     []PrivacyRange        `json:"ranges"`
}

// NewPrivacySettings describes the settings of personal data.
// applies names the keys whose stored value applies; the others are kept
// (SPEC §32.11).
func NewPrivacySettings(configured config.Privacy, stored privacy.TermsOverride, applies func(key string) bool) PrivacySettings {
	effective := stored.Only(applies).Apply(configured)
	out := PrivacySettings{Configured: privacyTerms(configured), Stored: stored, Effective: privacyTerms(effective)}
	if out.Stored.Days == nil {
		out.Stored.Days = map[string]int{}
	}
	for _, r := range config.PrivacyRanges {
		out.Ranges = append(out.Ranges, PrivacyRange{Key: r.Key, Min: r.Min, Max: r.Max})
	}
	return out
}

func privacyTerms(p config.Privacy) PrivacyTerms {
	out := PrivacyTerms{ControllerName: p.ControllerName, ControllerAddress: p.ControllerAddress, Contact: p.Contact, Days: map[string]int{}}
	for _, r := range config.PrivacyRanges {
		out.Days[r.Key] = p.Number(r.Key)
	}
	return out
}

// PublishNoticeRequest publishes the draft as the version the caller saw.
type PublishNoticeRequest struct {
	Version int `json:"version"`
}

func (s *Server) privacySection(w http.ResponseWriter) (Privacy, bool) {
	if s.o.Privacy == nil || s.o.PrivacyOn != nil && !s.o.PrivacyOn() {
		vaultError(w, ErrNotVault)
		return nil, false
	}
	return s.o.Privacy, true
}

// privacyError maps the errors of the section.
func privacyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, privacy.ErrNoNotice):
		writeError(w, http.StatusNotFound, "no_notice", "no version of the notice is published")
	case errors.Is(err, privacy.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such record")
	case errors.Is(err, privacy.ErrInvalid):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, privacy.ErrOldVersion):
		writeError(w, http.StatusConflict, "notice_changed", "another version of the notice is in force")
	case errors.Is(err, privacy.ErrUnchanged):
		writeError(w, http.StatusConflict, "unchanged", "the notice did not change since the version in force")
	case errors.Is(err, privacy.ErrRequestOpen):
		writeError(w, http.StatusConflict, "request_open", "a request of this type of the person is already waiting for an answer")
	case errors.Is(err, privacy.ErrRequestClosed):
		writeError(w, http.StatusConflict, "request_closed", "the request is closed")
	case errors.Is(err, privacy.ErrIncomplete):
		writeError(w, http.StatusConflict, "notice_incomplete", err.Error())
	case errors.Is(err, privacy.ErrNoCopy):
		writeError(w, http.StatusNotFound, "no_copy", "the request has no copy of data to download")
	default:
		vaultError(w, err)
	}
}

func (s *Server) handlePrivacyNotice(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.NoticeAdmin(r.Context())
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePrivacyDraft(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in privacy.Texts
	if !decodeJSON(w, r, &in, false) {
		return
	}
	if err := p.SetNoticeDraft(in); err != nil {
		privacyError(w, err)
		return
	}
	s.handlePrivacyNotice(w, r, c)
}

func (s *Server) handlePrivacyPublish(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in PublishNoticeRequest
	if !decodeJSON(w, r, &in, false) {
		return
	}
	v, err := p.PublishNotice(r.Context(), c.token, in.Version)
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

// handlePrivacyAcks exports the records of acknowledgement of one
// version (?version=) or of one person (?account=).
func (s *Server) handlePrivacyAcks(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	account := strings.TrimSpace(q.Get("account"))
	version := 0
	if v := q.Get("version"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "bad_request", "version must be a positive number")
			return
		}
		version = n
	}
	if (version > 0) == (account != "") {
		writeError(w, http.StatusBadRequest, "bad_request", "give version or account, one of them")
		return
	}
	out, _, err := p.Acknowledgements(r.Context(), version, account)
	if err != nil {
		privacyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out) //nolint:errcheck,gosec // CSV with nosniff (api.go), not a page; the client went away
}

// handleNoticeUnread exports the people who have not read the notice in
// force.
func (s *Server) handleNoticeUnread(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, _, err := p.NoticeUnreadCSV(r.Context())
	if err != nil {
		privacyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out) //nolint:errcheck // CSV with nosniff (api.go), not a page; the client went away
}

// handleNoticeFile answers the notice in force as an HTML file.
func (s *Server) handleNoticeFile(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, n, err := p.NoticeFile(r.URL.Query().Get("lang"))
	if err != nil {
		privacyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+privacy.NoticeFileName(n, r.URL.Query().Get("lang"))+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out) //nolint:errcheck,gosec // written by a template, a file to save; the client went away
}

func (s *Server) handlePrivacySettings(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.PrivacySettings()
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePrivacySettingsPut(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	var in privacy.TermsOverride
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, keys, err := p.SetPrivacySettings(in, c.token, c.ip)
	if err != nil {
		privacyError(w, err)
		return
	}
	if len(keys) > 0 {
		// The names of the changed keys only: values stay in the store.
		s.o.Events.Emit(events.Event{Event: events.SettingsChanged, Level: events.LevelMedium, ClientIP: c.ip,
			Data: map[string]any{"keys": keys, "by": c.token}})
	}
	writeJSON(w, http.StatusOK, out)
}
