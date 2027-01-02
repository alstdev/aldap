package admin

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the forms of the panel.
const (
	pathBlock      = "/users/block"
	pathUnblock    = "/users/unblock"
	pathUserLink   = "/users/link"
	pathLinkRevoke = "/users/link/revoke"
	pathTOTPReset  = "/users/app/disconnect"
	// pathPasswordRemove removes the own password of an account.
	pathPasswordRemove = "/users/password/remove"
	// pathTOTPLink creates a link for connecting 2FA, pathTOTPLinkRevoke
	// cancels it (SPEC §35.4).
	pathTOTPLink       = "/users/app/link"
	pathTOTPLinkRevoke = "/users/app/link/revoke"
	pathUnlock         = "/locks/remove"
	pathApprovalCancel = "/locks/requests/cancel"
	pathSync           = "/sync"
	pathTransition     = "/apps/transition"
	pathAdminLink      = "/admins/link"
	pathAdminLost      = "/admins/lost"
)

// Bounds of the values of the forms.
const (
	// maxAccountLen bounds the name of an account in an address or a form.
	maxAccountLen = 512
	// maxReasonLen bounds the reason of a block, as the core does.
	maxReasonLen = 512
	// dateLayout is the value of a date field.
	dateLayout = "2006-01-02"
)

// doneKeys are the messages a page shows after an action led to it.
var doneKeys = map[string]string{
	"blocked": "done.blocked", "unblocked": "done.unblocked", "unlocked": "done.unlocked",
	"request-canceled": "done.request_canceled", "request-gone": "done.request_gone",
	"link-canceled": "done.link_canceled", "app-disconnected": "done.app_disconnected", "password-removed": "done.password_removed",
	"app-password-revoked": "done.app_password_revoked", "app-passwords-revoked": "done.app_passwords_revoked",
	"approved": "done.approved", "rejected": "done.rejected", "transition": "done.transition", "saved": "done.saved",
	"change-required": "done.change_required", "capture": "done.capture", "access-restored": "done.access_restored",
	"changed": "done.changed", "no-storage": "done.no_storage", "not-allowed": "done.not_allowed",
	"app-saved": "done.app_saved", "app-deleted": "done.app_deleted", "notice-closed": "done.notice_closed", "notice-reset": "done.notice_reset",
	"confirm-needed": "done.confirm_needed",
	"role-lost":      "done.role_lost",
	"held-same":      "done.held_same", "held-other": "done.held_other", "held-links": "done.held_links", "held-waiting": "done.held_waiting", "held-partial": "done.held_partial",
	"session-ended": "sessions.ended", "sessions-ended": "sessions.others_ended",
	"notice-saved": "done.notice_saved", "notice-published": "done.notice_published",
	"request-closed": "done.request_closed", "request-registered": "done.request_registered", "copy-formed": "done.copy_formed",
	"postponed": "done.postponed", "deletion-done": "done.deletion_done", "deletion-partial": "done.deletion_partial",
	"copies-stale":    "done.copies_stale",
	"breach-recorded": "done.breach_recorded", "breach-saved": "done.breach_saved", "breach-closed": "done.breach_closed",
	"backup-marked": "done.backup_marked", "checked": "done.checked",
	"log-matches": "done.log_matches",
	// The actions on the service (SPEC §33.3).
	"reloaded": "done.reloaded", "reload-invalid": "done.reload_invalid",
	"backup-made": "done.backup_made", "backup-recent": "done.backup_recent", "backup-off": "done.backup_off", "backup-failed": "done.backup_failed",
	"store-opened": "done.store_opened", "store-locked": "done.store_locked", "permit-needed": "done.permit_needed",
	"record-on": "done.record_on", "record-off": "done.record_off", "record-no-file": "done.record_no_file", "record-invalid": "done.record_invalid",
	"admin-link-canceled": "done.admin_link_canceled",
	"locked":              "done.locked", "mode-on": "done.mode_on", "mode-off": "done.mode_off", "learning": "done.learning",
	"sync-started": "done.sync_started", "breached-started": "done.breached_started",
	// The own directory.
	"unit-created": "dir.done.unit_created", "unit-changed": "dir.done.unit_changed", "unit-deleted": "dir.done.unit_deleted",
	"user-created": "dir.done.user_created", "user-saved": "dir.done.user_saved", "user-deleted": "dir.done.user_deleted",
	"user-restored": "dir.done.user_restored", "enabled": "dir.done.enabled", "disabled": "dir.done.disabled",
	"group-added": "dir.done.group_added", "group-removed": "dir.done.group_removed",
	"key-added": "dir.done.key_added", "key-removed": "dir.done.key_removed",
	"bulk-delete": "dir.done.bulk_delete", "bulk-disable": "dir.done.bulk_disable",
	"group-created": "groups.done.created", "group-saved": "dir.done.user_saved", "group-deleted": "groups.done.deleted",
	"group-restored": "groups.done.restored", "member-added": "groups.done.member_added", "member-removed": "groups.done.member_removed",
	"field-created": "fields.done.created", "field-saved": "dir.done.user_saved", "field-deleted": "fields.done.deleted",
	"field-restored": "fields.done.restored",
	"nothing-delete": "dir.bulk.nothing_delete", "nothing-disable": "dir.bulk.nothing_disable",
}

// withNotice adds the message of an action to the address of a page.
func withNotice(target, notice string) string {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "notice=" + url.QueryEscape(notice)
}

// Operator reports whether the administrator may block, unlock and
// create links (SPEC §21.1).
func (p *panelPage) Operator() bool {
	return p.sess.Role == core.RoleOperator || p.sess.Role == core.RoleAdmin
}

// Admin reports whether the administrator may change settings.
func (p *panelPage) Admin() bool { return p.sess.Role == core.RoleAdmin }

// action starts a form of a signed-in administrator: the form is read,
// its hidden field is compared with the token of the session, and the
// session is checked by the core. It answers the refusal and returns
// false when any of that fails.
func (h *Handler) action(w http.ResponseWriter, r *http.Request, titleKey string) (*panelPage, bool) {
	if !h.form(w, r) {
		return nil, false
	}
	if id, _ := h.cookies.Session(r); id == "" {
		web.Redirect(w, pathSignIn)
		return nil, false
	}
	if !h.cookies.CheckSessionToken(r, r.PostForm.Get("csrf")) {
		h.Fail(w, r, http.StatusForbidden)
		return nil, false
	}
	return h.panel(w, r, titleKey)
}

// hiddenField is one value a form carries on.
type hiddenField struct{ Name, Value string }

// stepUpPage asks for a fresh 2FA code before a sensitive action.
type stepUpPage struct {
	*panelPage
	Action string
	Fields []hiddenField
	Back   string
	// Sign and SignDigest: the action is confirmed with the key of the
	// session; the page signs a new challenge, since the one of the first
	// form may expire while the code is typed.
	Sign, SignDigest string
}

// signedPaths are the actions confirmed with the key of the session,
// with the name of the action the challenge carries.
var signedPaths = map[string]string{pathDraftApply: core.ActionApply}

// outcome is how an action ended.
type outcome int

const (
	// done: the core did what was asked.
	done outcome = iota
	// answered: the refusal is written already.
	answered
	// invalid: the core refused the values; the form is shown again.
	invalid
)

// run performs an action and answers the refusals every action shares.
// back is the page the administrator came from. A sensitive action whose
// last 2FA check is too old leads to the page that asks for a code; the
// form of that page carries the values of the action and the code, and
// the code is checked first.
func (h *Handler) run(w http.ResponseWriter, r *http.Request, p *panelPage, back string, do func() error) outcome {
	code := strings.TrimSpace(r.PostForm.Get("otp"))
	if _, asked := r.PostForm["otp"]; asked {
		if !codeLooksValid(code) {
			h.stepUp(w, r, p, back, true)
			return answered
		}
		switch err := h.core.AdminStepUp(r.Context(), p.who, code); {
		case errors.Is(err, core.ErrCode):
			h.stepUp(w, r, p, back, true)
			return answered
		case err != nil:
			h.refused(w, r, err)
			return answered
		}
	}
	err := do()
	var refusal *core.Error
	switch {
	case err == nil:
		return done
	case errors.Is(err, core.ErrStepUp):
		h.stepUp(w, r, p, back, false)
	case errors.Is(err, core.ErrInvalid):
		return invalid
	case errors.Is(err, core.ErrForbidden):
		// The role does not allow the action; the page did not offer it.
		h.Fail(w, r, http.StatusForbidden)
	case errors.Is(err, core.ErrRole):
		h.failRole(w, r)
	case errors.As(err, &refusal) && (refusal.Code == "no_store" || refusal.Code == "not_vault"):
		web.Redirect(w, withNotice(back, "no-storage"))
	case errors.Is(err, core.ErrNotAllowed):
		// The configuration file changed since the page was shown.
		web.Redirect(w, withNotice(back, "not-allowed"))
	case errors.Is(err, core.ErrConflict), errors.Is(err, core.ErrNotFound):
		// Somebody else was faster, or the form was sent twice: the page
		// shows what is true now.
		web.Redirect(w, withNotice(back, "changed"))
	default:
		h.refused(w, r, err)
	}
	return answered
}

// codeLooksValid reports six digits: anything else is not sent to the
// core, where a wrong code counts as a failed sign-in.
func codeLooksValid(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// stepUp shows the page that asks for a fresh 2FA code. The values of
// the action travel in hidden fields; the code never does.
func (h *Handler) stepUp(w http.ResponseWriter, r *http.Request, base *panelPage, back string, refusedCode bool) {
	p := stepUpPage{panelPage: base, Action: r.URL.Path, Back: back}
	p.Title = p.T("stepup.title") + " · " + p.T("brand.name")
	signed := false
	if action, ok := signedPaths[r.URL.Path]; ok {
		p.Sign, p.SignDigest, signed = action, r.PostForm.Get("digest"), true
	}
	names := make([]string, 0, len(r.PostForm))
	for name := range r.PostForm {
		if name != "csrf" && name != "otp" && (!signed || name != "challenge" && name != "signature") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range r.PostForm[name] {
			p.Fields = append(p.Fields, hiddenField{Name: name, Value: v})
		}
	}
	status := http.StatusOK
	if refusedCode {
		p.Error, status = p.T("stepup.refused"), http.StatusForbidden
	}
	h.render.Render(w, status, "stepup", p)
}

// accountField reads the account a form is about; false when the form
// names none.
func accountField(r *http.Request) (string, bool) {
	account := r.PostForm.Get("account")
	return account, account != "" && len(account) <= maxAccountLen
}

// endOfDay reads the value of a date field as the last second of that
// day in the time zone of the pages.
func endOfDay(value string) (time.Time, bool) {
	day, err := time.ParseInLocation(dateLayout, value, time.Local)
	if err != nil {
		return time.Time{}, false
	}
	return day.AddDate(0, 0, 1).Add(-time.Second), true
}

func (h *Handler) block(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "users.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	st := cardState{Open: openBlock, Reason: strings.TrimSpace(r.PostForm.Get("reason")), Until: strings.TrimSpace(r.PostForm.Get("until"))}
	var until *time.Time
	if st.Reason == "" || len(st.Reason) > maxReasonLen {
		st.ReasonError = p.T("user.block.reason_error")
	}
	if st.Until != "" {
		if t, ok := endOfDay(st.Until); ok && t.After(p.Now) {
			until = &t
		} else {
			st.UntilError = p.T("user.block.until_error")
		}
	}
	if st.ReasonError != "" || st.UntilError != "" {
		h.card(w, r, p, account, st, http.StatusUnprocessableEntity)
		return
	}
	switch h.run(w, r, p, cardHref(account), func() error {
		return h.core.AdminBlock(r.Context(), p.who, account, st.Reason, until)
	}) {
	case done:
		web.Redirect(w, withNotice(cardHref(account), "blocked"))
	case invalid:
		st.ReasonError = p.T("user.block.reason_error")
		h.card(w, r, p, account, st, http.StatusUnprocessableEntity)
	case answered:
	}
}

// simple serves a form that names an account and has no other value.
func (h *Handler) simple(notice string, vaultOnly bool, do func(r *http.Request, who core.Caller, account string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := h.action(w, r, "users.title")
		if !ok {
			return
		}
		account, ok := accountField(r)
		if !ok {
			h.Fail(w, r, http.StatusBadRequest)
			return
		}
		// Without own passwords the action does not exist (SPEC §21.3);
		// the core refuses the actions with 2FA where nobody connects it.
		if vaultOnly && !p.Vault() {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		back := cardHref(account)
		switch h.run(w, r, p, back, func() error { return do(r, p.who, account) }) {
		case done:
			web.Redirect(w, withNotice(back, notice))
		case invalid:
			h.Fail(w, r, http.StatusBadRequest)
		case answered:
		}
	}
}

func (h *Handler) userLink(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "users.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.newLink(w, r, p, account, h.core.AdminUserLink)
}

// userTOTPLink creates a link for connecting 2FA to an account that signs
// in with the password of the directory.
func (h *Handler) userTOTPLink(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "users.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	h.newLink(w, r, p, account, h.core.AdminUserTOTPLink)
}

// newLink creates a link for an account and shows it on the card.
func (h *Handler) newLink(w http.ResponseWriter, r *http.Request, p *panelPage, account string, create func(context.Context, core.Caller, string) (core.Link, error)) {
	var link core.Link
	switch h.run(w, r, p, cardHref(account), func() (err error) {
		link, err = create(r.Context(), p.who, account)
		return err
	}) {
	case done:
		// The code is in this answer only: no address shows it again.
		h.card(w, r, p, account, cardState{Link: &link}, http.StatusOK)
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

func (h *Handler) unlock(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "locks.title")
	if !ok {
		return
	}
	target, key := r.PostForm.Get("target"), r.PostForm.Get("key")
	scope, profile := r.PostForm.Get("scope"), r.PostForm.Get("profile")
	if (target != core.TargetAccount && target != core.TargetIP) || key == "" || len(key) > maxAccountLen || !unlockScope(scope, profile) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	// The form of a card names its account and leads back to the card.
	back := pathLocks
	if account, ok := accountField(r); ok {
		back = cardHref(account)
	}
	switch h.run(w, r, p, back, func() error { return h.core.AdminUnlock(r.Context(), p.who, target, key, scope, profile) }) {
	case done:
		web.Redirect(w, withNotice(back, "unlocked"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// cancelApproval cancels the request of a person to confirm a sign-in: the
// sign-in is refused. An administrator cannot confirm it (SPEC §36.3).
func (h *Handler) cancelApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "locks.title")
	if !ok {
		return
	}
	id := r.PostForm.Get("id")
	if id == "" || len(id) > maxAccountLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	notice := "request-canceled"
	switch h.run(w, r, p, pathLocks, func() error {
		err := h.core.CancelApproval(r.Context(), p.who, id)
		if errors.Is(err, core.ErrNotFound) {
			// The person answered or the time ran out.
			notice, err = "request-gone", nil
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathLocks, notice))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// unlockScope reports whether the form names every lock (no scope) or
// one lock: of an application with its name, of all applications or of
// the directory.
func unlockScope(scope, profile string) bool {
	switch scope {
	case "":
		return profile == ""
	case core.ScopeApp:
		return profile != "" && len(profile) <= maxAccountLen
	case core.ScopeAll, core.ScopeDirectory:
		return profile == ""
	}
	return false
}

// changeView is one account a held update removes or disables.
type changeView struct {
	Name string
	Sub  string
	What string
}

// changeKeys are the texts of the kinds of change of a held update; any
// other kind reads as leaving the copy.
var changeKeys = map[string]string{
	"disabled":     "sync.change.disabled",
	"expired":      "sync.change.expired",
	"locked_in_ad": "sync.change.locked_ad",
}

// syncPage shows a held update of a directory copy (SPEC §17.3).
type syncPage struct {
	*panelPage
	App     string
	ID      string
	Text    string
	Before  string
	After   string
	Changes []changeView
	// More says how many accounts the list leaves out.
	More string
}

// changesShown bounds the list of accounts on the page of a held update.
const changesShown = 200

func profileOK(name string) bool { return name != "" && len(name) <= 128 }

func (h *Handler) syncReview(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "sync.title")
	if !ok {
		return
	}
	profile := r.URL.Query().Get("app")
	if !profileOK(profile) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	held, err := h.core.AdminHeld(r.Context(), base.who, profile)
	if errors.Is(err, core.ErrNotFound) {
		// Nothing is held any more: the overview says what is true now.
		web.Redirect(w, withNotice(pathHome, "changed"))
		return
	}
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := syncPage{panelPage: base, App: held.Profile, ID: held.ID}
	p.Text = p.T("sync.text", "app", held.Profile, "lost", p.Num(held.Lost), "before", p.Num(held.Before))
	p.Before, p.After = p.Num(held.Before), p.Num(held.After)
	for i, c := range held.Changes {
		if i == changesShown {
			p.More = p.N("sync.more", len(held.Changes)-changesShown)
			break
		}
		v := changeView{Name: c.Account, Sub: c.DN, What: p.T("sync.change.removed")}
		if key, ok := changeKeys[c.Change]; ok {
			v.What = p.T(key)
		}
		p.Changes = append(p.Changes, v)
	}
	h.render.Render(w, http.StatusOK, "sync", p)
}

func (h *Handler) syncDecide(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "sync.title")
	if !ok {
		return
	}
	profile, id, decision := r.PostForm.Get("app"), r.PostForm.Get("id"), r.PostForm.Get("decision")
	if !profileOK(profile) || id == "" || len(id) > 128 || (decision != core.DecisionApprove && decision != core.DecisionReject) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	switch h.run(w, r, p, pathHome, func() error { return h.core.AdminHeldDecide(r.Context(), p.who, profile, decision, id) }) {
	case done:
		notice := "approved"
		if decision == core.DecisionReject {
			notice = "rejected"
		}
		web.Redirect(w, withNotice(pathHome, notice))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

func (h *Handler) transition(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "apps.title")
	if !ok {
		return
	}
	profile := r.PostForm.Get("app")
	if !profileOK(profile) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Vault() {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	// The second button of the form returns the date to the configuration.
	var until *time.Time
	if r.PostForm.Get("reset") == "" {
		t, ok := endOfDay(strings.TrimSpace(r.PostForm.Get("until")))
		if !ok {
			h.appPage(w, r, p, profile, appState{DateError: true}, http.StatusUnprocessableEntity)
			return
		}
		until = &t
	}
	// A vanished application leads back to the list.
	switch h.run(w, r, p, pathApps, func() error { return h.core.AdminTransition(r.Context(), p.who, profile, until) }) {
	case done:
		web.Redirect(w, withNotice(appHref(profile), "transition"))
	case invalid:
		h.appPage(w, r, p, profile, appState{DateError: true}, http.StatusUnprocessableEntity)
	case answered:
	}
}

func (h *Handler) adminLink(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "admins.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	// A link created on the card of the account is shown there.
	card := r.PostForm.Get("card")
	back := pathAdmins
	if card != "" {
		if len(card) > maxAccountLen {
			h.Fail(w, r, http.StatusBadRequest)
			return
		}
		back = cardHref(card)
	}
	var link core.Link
	switch h.run(w, r, p, back, func() (err error) {
		link, err = h.core.AdminAdminLink(r.Context(), p.who, account)
		return err
	}) {
	case done:
		h.consoleLink(&link)
		if card != "" {
			h.card(w, r, p, card, cardState{Link: &link}, http.StatusOK)
			return
		}
		h.adminsPage(w, r, p, &link)
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// consoleLink gives a console link as the address of /connect of the
// panel, so that opening it fills the code in.
func (h *Handler) consoleLink(l *core.Link) {
	if l.URL == "" && l.Code != "" && h.origin != "" {
		l.URL = h.origin + pathConnect + "#" + l.Code
	}
}

// linkView is a created link, shown once.
type linkView struct {
	Title string
	// Code is the code of the link or, when the core knows the address
	// of the user page, the full address that ends with the code.
	Code  string
	Valid string
	Hint  string
	Back  string
	// Copy, Copied and Done are the texts of the buttons.
	Copy, Copied, Done string
}

// linkOf renders a created link: its code, or its full address when the
// core gives one, and how long it works.
func linkOf(p *panelPage, titleKey, hintKey string, l *core.Link, back string) *linkView {
	left := l.Expires.Sub(p.Now).Round(time.Minute)
	if left < time.Minute {
		left = time.Minute
	}
	cat := p.Catalog()
	v := &linkView{Title: p.T(titleKey, "name", l.Account), Code: l.Code, Back: back, Hint: p.T(hintKey),
		Copy: p.T("link.copy"), Copied: p.T("link.copied"), Done: p.T("link.done"),
		Valid: p.T("link.valid", "span", cat.Span(left), "time", cat.ClockOrDay(l.Expires, p.Now))}
	if fullLink(l) {
		v.Code, v.Hint, v.Copy = l.URL, p.T("link.url.hint"), p.T("link.url.copy")
	}
	return v
}

// maxLinkURL bounds the address of a link the panel shows.
const maxLinkURL = 512

// fullLink reports whether the core gave a usable address of the link:
// an https address that ends with the code of this link. Anything else
// is not shown, and the code alone is.
func fullLink(l *core.Link) bool {
	return l.Code != "" && len(l.URL) <= maxLinkURL && strings.HasPrefix(l.URL, "https://") &&
		strings.HasSuffix(l.URL, "#"+l.Code) && !strings.ContainsAny(l.URL, " \t\r\n")
}
