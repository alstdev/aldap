package webapi

// This file: the personal data section (SPEC §27) in server.mode = vault
// or standalone: the data processing notice on the user page, its
// acknowledgement as a step of the sign-in and of the password link, and
// its console page.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/vault"
)

// StepNotice is the step of a session that waits until the person reads the data
// processing notice (SPEC §27.2); only the notice and the sign-out are
// open.
const StepNotice = "notice"

// Actions of admin_action of the section.
const (
	ActionNoticeDraft = "notice_draft"
	ActionAcksExport  = "acks_export"
	// ActionUnreadExport: the people who have not read the notice in force.
	ActionUnreadExport = "unread_export"
)

// ErrNoticeRequired refuses a password set with a link before the person
// read the notice in force.
var ErrNoticeRequired = errors.New("webapi: the data processing notice must be read first")

// Privacy serves the personal data section (nil where it
// does not work, SPEC §27.1: its calls answer 404 and the user page has
// no notice). Its errors wrap the sentinels of internal/privacy and
// internal/api.
type Privacy interface {
	// NoticeVersion returns the version in force; privacy.ErrNoNotice
	// before the first one.
	NoticeVersion() (*privacy.Version, error)
	// NoticePending returns the version the account reads first; 0 when
	// none.
	NoticePending(key string) (int, error)
	// Acknowledge records that the account read version n;
	// privacy.ErrOldVersion when n is no longer the version in force.
	Acknowledge(key, account string, n int) error
	// KnowsBrowsers reports whether the account has read a version of the
	// notice that says its browsers are kept for days or longer (SPEC
	// §39.10).
	KnowsBrowsers(key string, days int) (bool, error)
	// NoticeAdmin returns what the console shows of the notice.
	NoticeAdmin(ctx context.Context) (NoticeAdmin, error)
	// SetNoticeDraft keeps the texts of the administrator.
	SetNoticeDraft(t privacy.Texts) error
	// PublishNotice publishes the draft as version n, the next one.
	PublishNotice(ctx context.Context, by string, n int) (privacy.VersionInfo, error)
	// Acknowledgements exports the records of one version or of one
	// person, named by the user name, as CSV with the number of rows.
	Acknowledgements(ctx context.Context, version int, account string) ([]byte, int, error)
	// NoticeUnread returns a page of the people with access who have not read
	// the notice in force (SPEC §47.7).
	NoticeUnread(ctx context.Context, offset, limit int) (NoticeUnread, error)
	// NoticeUnreadCSV exports all of them as CSV with the number of rows;
	// privacy.ErrNoNotice before the first version.
	NoticeUnreadCSV(ctx context.Context) ([]byte, int, error)
	// NoticeFile returns the version in force as an HTML file in lang with
	// its number (SPEC §47.4).
	NoticeFile(lang string) ([]byte, int, error)
	// DataRequests lists the requests of one state (api.RequestsOpen or
	// api.RequestsClosed).
	DataRequests(ctx context.Context, state string) (api.DataRequests, error)
	// DataRequest returns one request.
	DataRequest(ctx context.Context, id string) (api.DataRequest, error)
	// RegisterRequest records a written request.
	RegisterRequest(ctx context.Context, in api.DataRequestNew, by string) (api.DataRequest, error)
	// CloseRequest records the decision on a request.
	CloseRequest(ctx context.Context, id string, in api.DataRequestClose, by string) (api.DataRequest, error)
	// PortalPrivacy returns what the account page shows of personal data.
	PortalPrivacy(ctx context.Context, key string) (PortalPrivacy, error)
	// PortalRequest returns a request of the account and marks its answer
	// as seen; the request of another account is privacy.ErrNotFound.
	PortalRequest(ctx context.Context, key, id string) (PortalRequest, error)
	// PortalRequestCreate records a request sent on the user page.
	PortalRequestCreate(ctx context.Context, key, account string, in PortalRequestNew) (PortalRequest, error)
	// FormCopy forms the copy of data of an open request for a copy in
	// lang and closes the request (SPEC §27.3).
	FormCopy(ctx context.Context, id, lang, by string) (api.DataRequest, error)
	// CopyFile returns the kept copy of a written request for an
	// administrator; privacy.ErrNoCopy without one.
	CopyFile(ctx context.Context, id, by string) ([]byte, error)
	// PortalCopy checks the password and the 2FA code of the person
	// (ErrPassword, ErrCode) and hands over the copy of a request of the
	// account once; privacy.ErrNoCopy without one.
	PortalCopy(ctx context.Context, key, id, password, code string) ([]byte, error)
	// PlannedDeletion returns the steps of the next 7 days, those already
	// due and a held pass (SPEC §27.5).
	PlannedDeletion(ctx context.Context) (privacy.PlannedView, error)
	// PostponeDeletion puts off the next step of the account key id.
	PostponeDeletion(ctx context.Context, id string, in api.PlannedPostpone, by string) (privacy.Planned, error)
	// ConfirmHeldDeletion runs the held pass whose list token names;
	// privacy.ErrHeldChanged when that list is no longer held.
	ConfirmHeldDeletion(ctx context.Context, token, by string) (api.HeldResult, error)
	// Breaches returns the journal of data breaches, the latest learned
	// first (SPEC §27.10).
	Breaches(ctx context.Context) (api.Breaches, error)
	// Breach returns one breach.
	Breach(ctx context.Context, id string) (privacy.Breach, error)
	// CreateBreach records a breach.
	CreateBreach(ctx context.Context, f privacy.BreachFacts, by string) (privacy.Breach, error)
	// PatchBreach changes a breach and, with a summary, closes it;
	// privacy.ErrBreachClosed when it is closed already.
	PatchBreach(ctx context.Context, id string, p api.BreachPatch, by string) (privacy.Breach, error)
	// Register exports the register of processing in lang as Markdown and
	// records the export (SPEC §27.7).
	Register(ctx context.Context, lang, by string) ([]byte, error)
	// Compliance returns the items of the compliance page (SPEC §27.8).
	Compliance(ctx context.Context) (api.Compliance, error)
	// MarkBackup records that the administrator made sure the store is
	// backed up.
	MarkBackup(ctx context.Context, by string) (privacy.Mark, error)
	// Recipients returns who the settings in force give data of people to and
	// where (SPEC §47.5).
	Recipients(ctx context.Context) (api.Recipients, error)
}

// Notice is a version of the notice in one language.
type Notice struct {
	Version   int         `json:"version"`
	Published time.Time   `json:"published"`
	Doc       privacy.Doc `json:"doc"`
}

// NoticeUnread is a page of the people with access who have not read the
// notice in force.
type NoticeUnread struct {
	// Version is the version in force; 0 before the first one, with nobody in
	// the list.
	Version int `json:"version,omitempty"`
	// Items are the people of the page, Total all of them.
	Items   []privacy.Reader `json:"items"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	PerPage int              `json:"per_page"`
	// Outside counts the people with access who cannot sign in to the user
	// page: they get the printed notice.
	Outside int `json:"outside"`
	// URL is the address of the user page, to send to people.
	URL string `json:"url,omitempty"`
}

// NoticeAdmin is what the console shows of the notice.
type NoticeAdmin = api.PrivacyNotice

// NoticeAckRequest acknowledges a version of the notice.
type NoticeAckRequest struct {
	Version int `json:"version"`
}

// LinkNoticeTextRequest reads the notice on the way of a link of the user
// page.
type LinkNoticeTextRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	// Purpose is password (also "") or totp.
	Purpose string `json:"purpose,omitempty"`
	// Lang is en or uk; another one reads as en.
	Lang string `json:"lang,omitempty"`
}

// LinkNoticeRequest acknowledges the notice on the way of a link of the
// user page.
type LinkNoticeRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Version  int    `json:"version"`
	// Purpose is what the link is for: password (the default) or totp.
	Purpose string `json:"purpose,omitempty"`
}

// LinkCheck is the answer to a right name and code of a link.
type LinkCheck struct {
	// Notice is the version of the notice the person reads before the
	// new password; 0 when none.
	Notice int `json:"notice"`
	// Code tells that the new password needs a 2FA code (SPEC §32.1).
	Code bool `json:"code"`
	// Words are the words of the person a new password must not contain
	// (Portal.PortalWords), for a password link.
	Words []string `json:"words,omitempty"`
}

// PublishRequest publishes the draft; Version is the number the console
// showed, so a second click does not publish twice.
type PublishRequest struct {
	Version int    `json:"version"`
	Code    string `json:"code"`
}

// AcksRequest exports the records of acknowledgement of one version or of
// one person.
type AcksRequest struct {
	Version int    `json:"version,omitempty"`
	Account string `json:"account,omitempty"`
	Code    string `json:"code"`
}

// PrivacySettings are the settings of personal data with where each value
// comes from.
type PrivacySettings = api.PrivacySettings

// section returns the personal data section; nil while the configuration
// in force has none (Options.PrivacyOn).
func (s *Server) section() Privacy {
	if s.o.Privacy == nil || s.o.PrivacyOn != nil && !s.o.PrivacyOn() {
		return nil
	}
	return s.o.Privacy
}

// privacyOn returns the section or writes 404 where there is none.
func (s *Server) privacyOn(w http.ResponseWriter) (Privacy, bool) {
	p := s.section()
	if p == nil {
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return nil, false
	}
	return p, true
}

// privacyError maps the errors of the section to answers.
func (s *Server) privacyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, privacy.ErrNoNotice):
		writeError(w, http.StatusNotFound, "no_notice", "no version of the notice is published")
	case errors.Is(err, privacy.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such record")
	case errors.Is(err, privacy.ErrInvalid):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, privacy.ErrOldVersion):
		writeError(w, http.StatusConflict, "notice_changed", "another version of the notice is in force; read it again")
	case errors.Is(err, privacy.ErrUnchanged):
		writeError(w, http.StatusConflict, "unchanged", "the notice did not change since the version in force")
	case errors.Is(err, privacy.ErrIncomplete):
		writeError(w, http.StatusConflict, "notice_incomplete", err.Error())
	case errors.Is(err, privacy.ErrRequestOpen):
		writeError(w, http.StatusConflict, "request_open", "a request of this type is already waiting for an answer")
	case errors.Is(err, privacy.ErrRequestClosed):
		writeError(w, http.StatusConflict, "request_closed", "the request is closed")
	case errors.Is(err, privacy.ErrBreachClosed):
		writeError(w, http.StatusConflict, "breach_closed", "the breach is closed already")
	case errors.Is(err, privacy.ErrNoCopy):
		writeError(w, http.StatusNotFound, "no_copy", "the request has no copy of data to download")
	default:
		s.panelError(w, err)
	}
}

// noticeLang is the language of a notice the page asks for.
func noticeLang(lang string) string {
	if lang == privacy.LangUK {
		return privacy.LangUK
	}
	return privacy.LangEN
}

// handleNotice answers the version in force to a person who signed in, also
// while the notice is the step of the sign-in; nobody else reads it (SPEC
// §47.4).
func (s *Server) handleNotice(w http.ResponseWriter, r *http.Request, c *call) {
	if c.sess.step != "" && c.sess.step != StepNotice {
		writeError(w, http.StatusForbidden, "wrong_step", "the session does not open this call")
		return
	}
	s.writeNotice(w, noticeLang(r.URL.Query().Get("lang")))
}

// writeNotice answers the version in force in lang.
func (s *Server) writeNotice(w http.ResponseWriter, lang string) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	v, err := p.NoticeVersion()
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, Notice{Version: v.N, Published: v.Published, Doc: v.Doc(lang)})
}

// noticePending returns the version the account reads first; without the
// section, none.
func (s *Server) noticePending(key string) (int, error) {
	p := s.section()
	if p == nil {
		return 0, nil
	}
	return p.NoticePending(key)
}

// withNotice puts the notice before the step a signed-in session waits
// for (SPEC §27.2): the person reads it first, then sets a password if
// one is due.
func (s *Server) withNotice(sess *session) error {
	n, err := s.noticePending(sess.key)
	if err != nil || n == 0 {
		return err
	}
	sess.next, sess.step = sess.step, StepNotice
	return nil
}

// handleNoticeAck records that the person read the notice and opens the
// step after it.
func (s *Server) handleNoticeAck(w http.ResponseWriter, r *http.Request, c *call) {
	var req NoticeAckRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if err := p.Acknowledge(c.sess.key, c.sess.account, req.Version); err != nil && !errors.Is(err, privacy.ErrNoNotice) {
		s.privacyError(w, err)
		return
	}
	s.sessions.setStep(c.sid, c.sess.next)
	c.sess.step, c.sess.next = c.sess.next, ""
	writeJSON(w, s.portalSession(c.sess))
}

// handleLinkNotice records the acknowledgement of the notice on the way
// of a password link or a link for connecting 2FA: the name and the code
// of the link prove the person, and the link stays valid for its step.
func (s *Server) handleLinkNotice(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkNoticeRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if !linkPurpose(w, req.Purpose) {
		return
	}
	var ackErr error
	_, ok = s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() error {
		name := strings.TrimSpace(req.Username)
		if err := s.checkLinkOf(r.Context(), req.Purpose, name, req.Link); err != nil {
			return err
		}
		account, key := s.o.Portal.PortalName(name)
		ackErr = p.Acknowledge(key, account, req.Version)
		return nil
	})
	if !ok {
		return
	}
	if ackErr != nil && !errors.Is(ackErr, privacy.ErrNoNotice) {
		s.privacyError(w, ackErr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// linkPurpose checks the purpose of a link; it writes the refusal.
func linkPurpose(w http.ResponseWriter, purpose string) bool {
	if purpose == "" || purpose == vault.PurposePassword || purpose == vault.PurposeTOTP {
		return true
	}
	writeError(w, http.StatusBadRequest, "bad_request", "purpose is password or totp")
	return false
}

// handleLinkNoticeText answers the version in force on the way of a link:
// the name and the code of the link prove the person, as for the other steps
// of the link, which stays valid.
func (s *Server) handleLinkNoticeText(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkNoticeTextRequest
	if !decode(w, r, &req) || !linkPurpose(w, req.Purpose) {
		return
	}
	if _, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() error {
		return s.checkLinkOf(r.Context(), req.Purpose, strings.TrimSpace(req.Username), req.Link)
	}); ok {
		s.writeNotice(w, noticeLang(req.Lang))
	}
}

// handleNoticeCurrent answers the version in force to the console, for the
// page to print.
func (s *Server) handleNoticeCurrent(w http.ResponseWriter, r *http.Request, _ *call) {
	s.writeNotice(w, noticeLang(r.URL.Query().Get("lang")))
}

// handleNoticeFile answers the version in force as an HTML file.
func (s *Server) handleNoticeFile(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	lang := noticeLang(r.URL.Query().Get("lang"))
	out, n, err := p.NoticeFile(lang)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+privacy.NoticeFileName(n, lang)+`"`)
	_, _ = w.Write(out) //nolint:errcheck // the client went away
}

// handleNoticeUnread lists the people with access who have not read the
// notice in force.
func (s *Server) handleNoticeUnread(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	page, perPage, ok := pageParams(w, r)
	if !ok {
		return
	}
	out, err := p.NoticeUnread(r.Context(), (page-1)*perPage, perPage)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	out.Page, out.PerPage = page, perPage
	writeJSON(w, out)
}

// handleNoticeUnreadExport exports all of them; it asks for a 2FA code every
// time (SPEC §47.7).
func (s *Server) handleNoticeUnreadExport(w http.ResponseWriter, r *http.Request, c *call) {
	var req CodeRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	out, _, err := p.NoticeUnreadCSV(r.Context())
	if err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionUnreadExport, "notice")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="notice-unread.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out) //nolint:errcheck // the client went away
}

func (s *Server) handleNoticeAdmin(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	out, err := p.NoticeAdmin(r.Context())
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, out)
}

// handleNoticeDraft keeps the texts of the administrator. The draft
// changes nothing people see until it is published.
func (s *Server) handleNoticeDraft(w http.ResponseWriter, r *http.Request, c *call) {
	var req privacy.Texts
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if err := p.SetNoticeDraft(req); err != nil {
		s.privacyError(w, err)
		return
	}
	s.action(c, ActionNoticeDraft, "notice")
	s.handleNoticeAdmin(w, r, c)
}

// handlePublish publishes the next version; it asks for a 2FA code every
// time (SPEC §27.1).
func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request, c *call) {
	var req PublishRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	v, err := p.PublishNotice(r.Context(), c.sess.account, req.Version)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	writeJSON(w, v)
}

// handleAcks exports the records of acknowledgement; it asks for a 2FA
// code every time (SPEC §27.1).
func (s *Server) handleAcks(w http.ResponseWriter, r *http.Request, c *call) {
	var req AcksRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.privacyOn(w)
	if !ok {
		return
	}
	req.Account = strings.TrimSpace(req.Account)
	if (req.Version > 0) == (req.Account != "") {
		writeError(w, http.StatusBadRequest, "bad_request", "choose one version or one person")
		return
	}
	if !s.checkCode(w, c, req.Code, s.o.Now()) {
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	out, _, err := p.Acknowledgements(r.Context(), req.Version, req.Account)
	if err != nil {
		s.privacyError(w, err)
		return
	}
	target, file := req.Account, "acknowledgements-"+req.Account+".csv"
	if req.Version > 0 {
		target, file = fmt.Sprintf("version %d", req.Version), fmt.Sprintf("acknowledgements-v%d.csv", req.Version)
	}
	s.action(c, ActionAcksExport, target)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeFileName(file)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out) //nolint:errcheck // the client went away
}

// safeFileName keeps the characters a file name in a header can carry.
func safeFileName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '_'
	}, s)
}
