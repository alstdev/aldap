package admin

// This file: the draft of the console and the values of the console over
// keys of the configuration file (SPEC §33.6). A key is changed on its
// own page; what the administrator types goes into the draft of the
// account at once, by the script while typing and by the button, with or
// without the permission of the server. The page of the draft shows the
// changes and applies them with the permission, a fresh 2FA code and the
// signature of the browser; a draft with a critical change, or any draft
// without the permission, it asks to apply on the server (SPEC §33.5).
// The panel decides nothing: the core checks every call.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the draft.
const (
	pathConfigEdit   = "/settings/config/edit"
	pathConfigReset  = "/settings/config/reset"
	pathDraft        = "/settings/draft"
	pathDraftSave    = "/settings/draft/save"
	pathDraftReview  = "/settings/draft/review"
	pathDraftApply   = "/settings/draft/apply"
	pathDraftChange  = "/settings/draft/change"
	pathDraftDelete  = "/settings/draft/delete"
	maxConfigKeyLen  = 512
	maxDraftFieldLen = 64 << 10
)

// Kinds of the field of a value.
const (
	kindText   = "text"
	kindBool   = "bool"
	kindLines  = "lines"
	kindPairs  = "pairs"
	kindJSON   = "json"
	kindSecret = "secret"
	kindNumber = "number"
)

// draftNotices are the messages of the page of the draft after an action.
var draftNotices = map[string]string{
	"applied": "draft.done.applied", "applied-restart": "draft.done.applied_restart", "deleted": "draft.done.deleted",
	"reviewed": "draft.done.reviewed", "draft-changed": "draft.refused.changed", "diverged": "draft.refused.diverged",
	"invalid": "draft.refused.invalid", "critical": "draft.refused.critical", "unsigned": "permit.error.unsigned",
	"permit": "draft.refused.permit", "reset": "draft.done.reset", "return": "draft.done.return", "capture": "draft.done.capture", "read-only": "draft.refused.read_only",
	"many": "permit.error.too_many", "no-storage": "draft.edit.no_store",
}

// fieldKind is the field of a value of the type typ.
func fieldKind(typ string, secret bool) string {
	switch {
	case typ == "table of secret" || typ == "table of string":
		return kindPairs
	case secret:
		return kindSecret
	case typ == "bool":
		return kindBool
	case typ == "int" || typ == "float":
		return kindNumber
	case typ == "[]string":
		return kindLines
	case typ == "string" || typ == "duration" || typ == "size" || typ == "percent":
		return kindText
	}
	// Arrays of tables, lists of other values and tables of lists.
	return kindJSON
}

// valueJSON turns what was typed into the field of kind into the JSON
// text the core keeps: nothing typed is dropped; the core checks the
// value and says what is wrong with it.
func valueJSON(kind, text string) string {
	quote := func(s string) string {
		b, _ := json.Marshal(s) //nolint:errcheck,errchkjson // a string always marshals
		return string(b)
	}
	switch kind {
	case kindBool:
		if text == "true" || text == "false" {
			return text
		}
	case kindNumber:
		t := strings.TrimSpace(text)
		if _, err := strconv.ParseFloat(t, 64); err == nil && json.Valid([]byte(t)) {
			return t
		}
		return quote(t)
	case kindLines:
		items := []string{}
		for line := range strings.SplitSeq(text, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				items = append(items, line)
			}
		}
		b, _ := json.Marshal(items) //nolint:errcheck,errchkjson // strings always marshal
		return string(b)
	case kindPairs:
		pairs := map[string]string{}
		for line := range strings.SplitSeq(text, "\n") {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			k, v, _ := strings.Cut(line, "=")
			pairs[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		b, _ := json.Marshal(pairs) //nolint:errcheck,errchkjson // strings always marshal
		return string(b)
	case kindJSON:
		if t := strings.TrimSpace(text); json.Valid([]byte(t)) {
			return t
		}
	case kindSecret:
		return quote(text)
	}
	return quote(strings.TrimSpace(text))
}

// valueText turns the JSON text of a value into the text of its field.
func valueText(kind, value string) string {
	if value == "" {
		return ""
	}
	switch kind {
	case kindText, kindNumber, kindBool, kindJSON:
		// A field that is not JSON was kept as a string: it shows as
		// typed.
		var s string
		if json.Unmarshal([]byte(value), &s) == nil {
			return s
		}
		return value
	case kindLines:
		var items []string
		if json.Unmarshal([]byte(value), &items) == nil {
			return strings.Join(items, "\n")
		}
	case kindPairs:
		var pairs map[string]string
		if json.Unmarshal([]byte(value), &pairs) == nil {
			keys := make([]string, 0, len(pairs))
			for k := range pairs {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			lines := make([]string, 0, len(keys))
			for _, k := range keys {
				lines = append(lines, k+" = "+pairs[k])
			}
			return strings.Join(lines, "\n")
		}
	}
	return value
}

// configEditPage is the data of the page that changes one key.
type configEditPage struct {
	*panelPage
	Crumbs []crumb
	Key    string
	// Locked: without the permission of the server the page shows only
	// the name of the key.
	Locked bool
	// Refused says why the console cannot change the key.
	Refused string
	Info    *core.KeyInfo
	Kind    string
	// Text is the text of the field: what was typed, the draft or the
	// value in force.
	Text, Current, Origin string
	// Hint and Guide are the hint of approve_mode and the link to its
	// explanation (SPEC §33.10); empty for the other keys.
	Hint, Guide string
	// WarnValues are the values the page warns about, by a space, for the
	// key of the passwords an application takes (SPEC §43.12); Warned: the
	// value shown is one of them.
	WarnValues string
	Warned     bool
	// InDraft: the draft holds the key.
	InDraft bool
	// Saved says that the key went into the draft; NeedPermit that the
	// draft is applied with the permission of the server only.
	Saved, NeedPermit bool
	// Error says why the draft did not take the value.
	Error string
}

// configEdit shows the page that changes one key.
func (h *Handler) configEdit(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "draft.edit.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" || len(key) > maxConfigKeyLen {
		web.Redirect(w, pathConfig)
		return
	}
	p := h.keyPage(base, key)
	if !base.Permit.Active() {
		p.Locked = true
		h.render.Render(w, http.StatusOK, "configedit", p)
		return
	}
	if !h.fillEdit(w, r, p, "") {
		return
	}
	h.render.Render(w, http.StatusOK, "configedit", p)
}

// keyPage starts the page that changes key.
func (h *Handler) keyPage(base *panelPage, key string) *configEditPage {
	p := &configEditPage{panelPage: base, Key: key, Crumbs: []crumb{{Href: pathSettings, Text: base.T("settings.title")},
		{Href: pathConfig, Text: base.T("config.title")}, {Text: key}}}
	if p.Guide = guideHref(key); p.Guide != "" {
		p.Hint = base.keyHint(approveModePattern)
	}
	return p
}

// fillEdit reads the key and the draft from the core; typed, when not
// empty, is what the administrator typed and stays in the field.
func (h *Handler) fillEdit(w http.ResponseWriter, r *http.Request, p *configEditPage, typed string) bool {
	info, err := h.core.AdminConfigKey(r.Context(), p.who, p.Key)
	switch {
	case errors.Is(err, core.ErrPermit):
		p.Locked = true
		return true
	case errors.Is(err, core.ErrInvalid):
		p.Refused = p.T("draft.edit.refused")
		return true
	case refusalCode(err) == core.CodeNoStore:
		p.Refused = p.T("draft.edit.no_store")
		return true
	case err != nil:
		h.refused(w, r, err)
		return false
	}
	p.Info, p.Kind = &info, fieldKind(info.Type, info.Secret)
	p.Current, p.Origin = valueText(p.Kind, info.Value), p.T("apps.origin.default")
	if key, ok := originKeys[info.Origin]; ok {
		p.Origin = p.T(key)
	}
	p.Text = p.Current
	if d, err := h.core.AdminDraft(r.Context(), p.who); err == nil {
		for _, e := range d.Entries {
			if e.Key == p.Key {
				p.InDraft, p.Text = true, valueText(p.Kind, e.Value)
			}
		}
	}
	if p.Kind == kindSecret || p.Kind == kindPairs && info.Secret {
		p.Text, p.Current = "", ""
	}
	if typed != "" {
		p.Text = typed
	}
	h.warnTakes(r.Context(), p)
	return true
}

// warnTakes adds the warning about the Insigno password to the key of the
// passwords an application takes (SPEC §43.12). An application that does
// not check them itself has no password of its own to choose; without the
// permission of the server the page cannot tell and warns.
func (h *Handler) warnTakes(ctx context.Context, p *configEditPage) {
	rest, ok := strings.CutPrefix(p.Key, "profile.")
	name, key := strings.CutSuffix(rest, ".password")
	if !ok || !key || !profileOK(name) || !p.Vault() {
		return
	}
	auth, err := h.core.AdminConfigKey(ctx, p.who, "profile."+name+".auth")
	if errors.Is(err, core.ErrPermit) || err == nil && auth.Value == `"local"` {
		p.WarnValues, p.Warned = strings.Join(takesMain, " "), slices.Contains(takesMain, strings.TrimSpace(p.Text))
	}
}

// draftSave puts one key into the draft. The script sends the form while
// the administrator types (autosave = 1) and gets the status only; the
// button shows the page again with what was typed and says where it
// went.
func (h *Handler) draftSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "draft.edit.title")
	if !ok {
		return
	}
	key := strings.TrimSpace(r.PostForm.Get("key"))
	text := r.PostForm.Get("value")
	kind := r.PostForm.Get("kind")
	auto := r.PostForm.Get("autosave") == "1"
	drop := r.PostForm.Get("drop") == "1"
	if key == "" || len(key) > maxConfigKeyLen || len(text) > maxDraftFieldLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	_, err := h.core.AdminDraftSave(r.Context(), p.who, key, valueJSON(kind, text), drop)
	if auto {
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, core.ErrSession):
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusConflict)
		}
		return
	}
	if drop && err == nil {
		web.Redirect(w, pathDraft)
		return
	}
	e := h.keyPage(p, key)
	if p.Permit != nil {
		// A request asked from this page returns to it.
		p.Permit.Back = editHref(key)
	}
	switch {
	case err == nil:
		e.Saved, e.NeedPermit = true, !p.Permit.Active()
	case errors.Is(err, core.ErrInvalid):
		e.Error = p.T("draft.edit.not_saved")
	case refusalCode(err) == core.CodeNoStore:
		e.Error = p.T("draft.edit.no_store")
	default:
		h.refused(w, r, err)
		return
	}
	if e.NeedPermit || e.Error != "" && !p.Permit.Active() {
		e.Locked, e.Text, e.Kind = true, text, kind
		h.warnTakes(r.Context(), e)
		h.render.Render(w, http.StatusOK, "configedit", e)
		return
	}
	if !h.fillEdit(w, r, e, text) {
		return
	}
	if e.Kind != kind {
		e.Text = text
	}
	h.render.Render(w, http.StatusOK, "configedit", e)
}

// refusalCode is the code of a refusal of the core, "" for another
// error.
func refusalCode(err error) string {
	var e *core.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// draftRow is one key of the page of the draft.
type draftRow struct {
	core.DraftEntry
	Text, CurrentText, EditHref string
}

// draftPage is the data of the page of the draft.
type draftPage struct {
	*panelPage
	Crumbs []crumb
	Draft  core.Draft
	// Summary: without the permission of the server only the count and
	// the time of the draft show.
	Summary  bool
	Rows     []draftRow
	Errors   []string
	Diverged bool
	Changed  string
	CanApply bool
	// Asked is the request to apply the draft on the server; AskPending
	// reports it waits for an answer, and CanAsk offers to make one.
	Asked      *askView
	AskPending bool
	CanAsk     bool
}

// askView is the request of the kind change of the session.
type askView struct {
	// State is one of core.Change*.
	State string
	// Code, Grouped, Command and Until describe a request that waits for
	// an answer, as the permission of the server does.
	Code, Grouped, Command, Until string
}

// Pending reports a request that waits for an answer.
func (v *askView) Pending() bool { return v != nil && v.State == core.ChangePending }

// askOf is what the page shows of the request to apply the draft on the
// server; nil without one.
func askOf(p *panelPage, rq *core.ChangeRequest) *askView {
	if rq == nil {
		return nil
	}
	v := &askView{State: rq.State}
	if v.Pending() {
		v.Code, v.Grouped = rq.Code, groupCode(rq.Code)
		v.Command = "aldapctl request approve " + rq.Code
		v.Until = p.T("permit.pending.until", "time", p.Catalog().Clock(rq.Expires))
	}
	return v
}

// draft shows the draft of the administrator.
func (h *Handler) draft(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "draft.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	p := draftPage{panelPage: base, Crumbs: []crumb{{Href: pathSettings, Text: base.T("settings.title")}, {Text: base.T("draft.title")}}}
	if key, ok := draftNotices[r.URL.Query().Get("notice")]; ok {
		p.Notice = p.T(key)
	}
	d, err := h.core.AdminDraft(r.Context(), base.who)
	switch {
	case refusalCode(err) == core.CodeNoStore:
		p.Error = p.T("draft.edit.no_store")
		h.render.Render(w, http.StatusOK, "draft", p)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	p.fill(d, base.Permit.Active())
	h.render.Render(w, http.StatusOK, "draft", p)
}

// fill puts the draft on the page: the summary without the permission
// of the server, every key with it, and what the page offers.
func (p *draftPage) fill(d core.Draft, permitted bool) {
	p.Draft, p.Summary = d, !permitted || d.Summary()
	if d.Changed != nil {
		p.Changed = p.Catalog().DayTime(*d.Changed, p.Now)
	}
	for _, e := range d.Entries {
		kind := fieldKind(e.Type, e.Secret)
		row := draftRow{DraftEntry: e, Text: valueText(kind, e.Value), CurrentText: valueText(kind, e.Current), EditHref: editHref(e.Key)}
		p.Diverged = p.Diverged || e.Diverged
		p.Rows = append(p.Rows, row)
	}
	for _, is := range d.Errors {
		p.Errors = append(p.Errors, issueText(is))
	}
	p.CanApply = !p.Summary && d.Exists && !p.Diverged && !d.Critical && len(p.Errors) == 0
	p.Asked = askOf(p.panelPage, d.Request)
	// Without the permission any draft is asked for on the server; with
	// it, a draft with a critical change that can apply otherwise.
	p.AskPending = p.Asked.Pending()
	p.CanAsk = d.Exists && d.Digest != "" && !p.AskPending && (p.Summary || d.Critical && !p.Diverged && len(p.Errors) == 0)
}

// draftChange asks to apply the draft the page showed on the server: the
// form carries its digest and the signature of the browser over a
// challenge that names it. No permission of the server is needed.
func (h *Handler) draftChange(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "draft.title")
	if !ok {
		return
	}
	digest := r.PostForm.Get("digest")
	if digest == "" || len(digest) > 128 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	_, err := h.core.AdminChangeRequest(r.Context(), p.who, digest, field(r, "challenge"), field(r, "signature"))
	notice := ""
	switch {
	case err == nil, errors.Is(err, core.ErrNotFound):
	case errors.Is(err, core.ErrUnsigned):
		notice = "unsigned"
	case errors.Is(err, core.ErrTooManyRequests):
		notice = "many"
	case errors.Is(err, core.ErrNotAllowed):
		notice = "read-only"
	default:
		switch refusalCode(err) {
		case core.CodeDraftChanged:
			notice = "draft-changed"
		case core.CodeDraftDiverged:
			notice = "diverged"
		case core.CodeDraftInvalid:
			notice = "invalid"
		case core.CodeNoStore:
			notice = "no-storage"
		default:
			h.refused(w, r, err)
			return
		}
	}
	if notice == "" {
		web.Redirect(w, pathDraft)
		return
	}
	web.Redirect(w, withNotice(pathDraft, notice))
}

// draftReview takes the values in force of the keys that changed since
// as the new base of the draft.
func (h *Handler) draftReview(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "draft.title")
	if !ok {
		return
	}
	_, err := h.core.AdminDraftReview(r.Context(), p.who)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(pathDraft, "reviewed"))
	case errors.Is(err, core.ErrPermit):
		web.Redirect(w, withNotice(pathDraft, "permit"))
	case errors.Is(err, core.ErrNotFound):
		web.Redirect(w, pathDraft)
	default:
		h.refused(w, r, err)
	}
}

// draftApply applies the draft the page showed: the form carries its
// digest and the signature of the browser over a challenge that names
// it; a sensitive action asks for a fresh 2FA code first.
func (h *Handler) draftApply(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "draft.title")
	if !ok {
		return
	}
	digest := r.PostForm.Get("digest")
	if digest == "" || len(digest) > 128 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	notice := ""
	var applied core.DraftApplied
	out := h.run(w, r, p, pathDraft, func() error {
		var err error
		applied, err = h.core.AdminDraftApply(r.Context(), p.who, digest, field(r, "challenge"), field(r, "signature"))
		switch {
		case errors.Is(err, core.ErrUnsigned):
			notice = "unsigned"
		case errors.Is(err, core.ErrPermit):
			notice = "permit"
		case errors.Is(err, core.ErrNotAllowed):
			notice = "read-only"
		default:
			switch refusalCode(err) {
			case core.CodeDraftChanged:
				notice = "draft-changed"
			case core.CodeDraftDiverged:
				notice = "diverged"
			case core.CodeDraftInvalid:
				notice = "invalid"
			case core.CodeChangeRequired:
				notice = "critical"
			default:
				return err
			}
		}
		return nil
	})
	if out != done {
		return
	}
	if notice == "" {
		notice = "applied"
		if len(applied.Restart) > 0 {
			notice = "applied-restart"
		}
	}
	web.Redirect(w, withNotice(pathDraft, notice))
}

// draftDelete removes the draft of the administrator after a fresh 2FA
// code.
func (h *Handler) draftDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "draft.title")
	if !ok {
		return
	}
	if h.run(w, r, p, pathDraft, func() error { return h.core.AdminDraftDelete(r.Context(), p.who) }) == done {
		web.Redirect(w, withNotice(pathDraft, "deleted"))
	}
}

// configReset returns a key to the value of the configuration file. The
// return of a critical key goes into the draft: it is confirmed on the
// server, as any other change of the key.
func (h *Handler) configReset(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "config.title")
	if !ok {
		return
	}
	key := strings.TrimSpace(r.PostForm.Get("key"))
	if key == "" || len(key) > maxConfigKeyLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := pathConfig
	notice := "reset"
	out := h.run(w, r, p, back, func() error {
		err := h.core.AdminConfigReset(r.Context(), p.who, key)
		switch {
		case errors.Is(err, core.ErrPermit):
			notice = "permit"
		case errors.Is(err, core.ErrNotAllowed):
			notice = "read-only"
		case refusalCode(err) == core.CodeChangeRequired:
			back, notice = pathDraft, "return"
			return h.core.AdminDraftReturn(r.Context(), p.who, key)
		default:
			return err
		}
		return nil
	})
	if out == done {
		web.Redirect(w, back+"?"+url.Values{"notice": {notice}}.Encode())
	}
}

// editHref is the address of the page that changes key.
func editHref(key string) string {
	return fmt.Sprintf("%s?%s", pathConfigEdit, url.Values{"key": {key}}.Encode())
}
