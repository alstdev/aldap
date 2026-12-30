// Package portal is the user page (SPEC §22): sign-in, setting the own
// password with a password link or after a sign-in with the current work
// password, the account screen, the change of the password and the
// connection of an authenticator application. Every page is built from the answers
// of the core; the page decides nothing itself. Sessions, the limits of
// sign-in, the access of an account and the password policy are checked
// by the core on every call.
package portal

import (
	"cmp"
	"context"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/applog"
	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

//go:embed templates/*.html
var templates embed.FS

// Core is what the user page needs from the core (core.Client implements
// it).
type Core interface {
	PortalInfo(ctx context.Context, who core.Caller) (core.PortalInfo, error)
	PortalLogin(ctx context.Context, who core.Caller, username, password, code, key string) (core.PortalLogin, error)
	PortalCode(ctx context.Context, who core.Caller, code string) (core.PortalLogin, error)
	PortalSession(ctx context.Context, who core.Caller) (core.PortalSession, error)
	PortalChallenge(ctx context.Context, who core.Caller) (core.PageChallenge, error)
	PortalLogout(ctx context.Context, who core.Caller) error
	PortalAccount(ctx context.Context, who core.Caller) (core.PortalAccount, error)
	PortalLinkCheck(ctx context.Context, who core.Caller, username, link string) (core.PortalLink, error)
	PortalLinkNotice(ctx context.Context, who core.Caller, purpose, username, link string, version int) error
	PortalNotice(ctx context.Context, who core.Caller, lang string) (core.Notice, error)
	PortalLinkNoticeText(ctx context.Context, who core.Caller, purpose, username, link, lang string) (core.Notice, error)
	PortalNoticeAck(ctx context.Context, who core.Caller, version int) (core.PortalSession, error)
	PortalLinkPassword(ctx context.Context, who core.Caller, username, link, password, code string) error
	PortalTOTPLinkCheck(ctx context.Context, who core.Caller, username, link string) (core.PortalLink, error)
	PortalTOTPLinkStart(ctx context.Context, who core.Caller, username, link, password string) (core.Enrolment, error)
	PortalTOTPLinkConfirm(ctx context.Context, who core.Caller, username, link, code string) error
	PortalEnrolStart(ctx context.Context, who core.Caller) (core.Enrolment, error)
	PortalEnrolConfirm(ctx context.Context, who core.Caller, code string) error
	PortalCloseMerged(ctx context.Context, who core.Caller) error
	PortalSetPassword(ctx context.Context, who core.Caller, current, password string) error
	PortalChangePassword(ctx context.Context, who core.Caller, current, code, password string) error
	PortalTOTPStart(ctx context.Context, who core.Caller) (core.Enrolment, error)
	PortalTOTPConfirm(ctx context.Context, who core.Caller, password, code string) error
	PortalKeyAdd(ctx context.Context, who core.Caller, key, password, code string) error
	PortalKeyRemove(ctx context.Context, who core.Caller, fp, password, code string) error
	PortalAppGenerate(ctx context.Context, who core.Caller, profile, current, code string, sign core.ActionProof) (string, error)
	PortalAppSet(ctx context.Context, who core.Caller, profile, current, code, password string, sign core.ActionProof) error
	PortalAppRevoke(ctx context.Context, who core.Caller, profile, current, code string) error
	PortalSessionsEnd(ctx context.Context, who core.Caller, session, current, code string) error
	PortalRestoreAccess(ctx context.Context, who core.Caller, profile, code string) error
	PortalApprovals(ctx context.Context, who core.Caller) (core.PortalApprovals, error)
	PortalAnswer(ctx context.Context, who core.Caller, id, answer string, sign core.ActionProof) error
	PortalWindowSet(ctx context.Context, who core.Caller, app string, open bool, sign core.ActionProof) error
	PortalDisown(ctx context.Context, who core.Caller, id string, sign core.ActionProof) error
	PortalSystemCode(ctx context.Context, who core.Caller, system, code string, sign core.ActionProof) (core.PairingCode, error)
	PortalSystemDisconnect(ctx context.Context, who core.Caller, system string) error
	PortalDetails(ctx context.Context, who core.Caller, fields map[string][]string, version int64, password, code string) error
	PortalRequest(ctx context.Context, who core.Caller, id string) (core.PortalRequest, error)
	PortalRequestCreate(ctx context.Context, who core.Caller, typ, comment, lang string) (core.PortalRequest, error)
	PortalCopy(ctx context.Context, who core.Caller, id, password, code string) ([]byte, error)
}

// Paths of the user page.
const (
	pathHome   = "/"
	pathSignIn = "/sign-in"
	// pathCode is the second step of a sign-in: the 2FA code.
	pathCode    = "/sign-in/code"
	pathSignOut = "/sign-out"
	// pathLink is the address a password link leads to; the code of the
	// link follows "#" and never reaches the server with the address.
	pathLink    = "/set-password"
	pathLinkNew = "/set-password/new"
	pathNew     = "/new-password"
	pathChange  = "/password"
	// pathApp starts the connection of an authenticator application and
	// shows its secret once; pathAppConfirm takes the first code. Both
	// are also the step of a sign-in without a code while people connect
	// 2FA themselves (core.StepConnectApp).
	pathApp        = "/app"
	pathAppConfirm = "/app/confirm"
	// pathMerged closes the notice that the 2FA codes became one.
	pathMerged = "/totp/merged"
)

// nextPassword and nextApprovals are the pages a sign-in leads to instead
// of the home page: «Change password» (SPEC §31.10) and the requests to
// confirm a sign-in (SPEC §36.3), for the links to them. The sign-in and
// the 2FA code carry them as the value of the field or query key next; any
// other value is ignored, so the key names no address.
const (
	keyNext       = "next"
	nextPassword  = "password"
	nextApprovals = "approvals"
)

// nextPaths are the addresses of the values of next.
var nextPaths = map[string]string{nextPassword: pathChange, nextApprovals: pathApprove}

// nextOf keeps only a value of next the pages know.
func nextOf(v string) string {
	if nextPaths[v] == "" {
		return ""
	}
	return v
}

// afterStep is where a session that waits for step goes after the
// sign-in or the 2FA code: a session that opened the account goes to the
// page the sign-in started at, and the 2FA code carries that on.
func afterStep(step, next string) string {
	path := stepPath(step)
	if next = nextOf(next); next == "" {
		return path
	}
	switch path {
	case pathHome:
		return nextPaths[next]
	case pathCode:
		return pathCode + "?" + keyNext + "=" + next
	}
	return path
}

// Bounds of the form values.
const (
	maxName     = 256
	maxLinkCode = 64
	// maxPassword is the longest password that is passed on to the core,
	// in bytes; the policy of the core sets the real limit.
	maxPassword = 1024
	// codeDigits is the length of a 2FA code.
	codeDigits = 6
)

// infoTTL is how long the texts and the password rules of the core are
// kept between requests.
const infoTTL = 30 * time.Second

// Options wire a Handler.
type Options struct {
	Core   Core
	Logger *slog.Logger
	// Now is the clock of the pages (default time.Now).
	Now func() time.Time
}

// Handler serves the user page.
type Handler struct {
	core Core
	// quiet is the log: a request without a session can cause nearly every
	// line of these pages, and the others need no more (SPEC §49.4).
	quiet   *slog.Logger
	now     func() time.Time
	render  *ui.Renderer
	cookies web.Cookies
	mux     *web.Routes

	mu     sync.Mutex
	info   core.PortalInfo
	infoAt time.Time
}

// parsedPages parses the pages of the program once: they do not change.
var parsedPages = sync.OnceValues(func() (*ui.PageSet, error) {
	pages, err := fs.Sub(templates, "templates")
	if err != nil {
		return nil, err
	}
	return ui.ParsePages(pages, ui.IconsPortal)
})

// New builds the user page.
func New(o Options) (*Handler, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	h := &Handler{core: o.Core, quiet: applog.EveryMinute(o.Logger, o.Now), now: o.Now, cookies: web.NewCookies("portal")}
	bundle, err := ui.LoadBundle(func(lang, key string) {
		h.quiet.Error("text missing in the catalog", "lang", lang, "key", key)
	})
	if err != nil {
		return nil, err
	}
	pages, err := parsedPages()
	if err != nil {
		return nil, err
	}
	h.render = ui.NewRenderer(bundle, pages, h.quiet)
	h.render.SetClock(o.Now)
	h.mux = web.NewRoutes()
	h.mux.Handle("GET "+ui.AssetsPrefix, h.render.Assets())
	h.mux.HandleFunc("GET "+pathManifest, h.manifest)
	h.mux.HandleFunc("POST "+ui.PrefsPath, h.prefs)
	h.mux.HandleFunc("GET "+pathSignIn, h.signInPage)
	h.mux.HandleFunc("POST "+pathSignIn, h.signIn)
	h.mux.HandleFunc("GET "+pathCode, h.codePage)
	h.mux.HandleFunc("POST "+pathCode, h.code)
	h.mux.HandleFunc("POST "+pathSignOut, h.signOut)
	h.mux.HandleFunc("GET "+pathLink, h.ownPasswords(h.linkPage))
	h.mux.HandleFunc("POST "+pathLink, h.ownPasswords(h.linkCheck))
	h.mux.HandleFunc("POST "+pathLinkNew, h.ownPasswords(h.linkPassword))
	h.mux.HandleFunc("POST "+pathLinkNotice, h.ownPasswords(h.linkNoticeAck))
	h.mux.HandleFunc("GET "+pathAppLink, h.appLinkPage)
	h.mux.HandleFunc("POST "+pathAppLink, h.appLinkCheck)
	h.mux.HandleFunc("POST "+pathAppLinkNotice, h.appLinkNoticeAck)
	h.mux.HandleFunc("POST "+pathAppLinkPassword, h.appLinkPassword)
	h.mux.HandleFunc("POST "+pathAppLinkConfirm, h.appLinkConfirm)
	h.mux.HandleFunc("GET "+pathNotice, h.noticeAgainPage)
	h.mux.HandleFunc("GET "+pathNoticeStep, h.noticeStepPage)
	h.mux.HandleFunc("POST "+pathNoticeStep, h.noticeAck)
	h.mux.HandleFunc("GET "+pathNew, h.newPasswordPage)
	h.mux.HandleFunc("POST "+pathNew, h.newPassword)
	h.mux.HandleFunc("GET "+pathChange, h.changePage)
	h.mux.HandleFunc("POST "+pathChange, h.change)
	h.mux.HandleFunc("GET "+pathApp, h.appPage)
	h.mux.HandleFunc("POST "+pathApp, h.appStart)
	h.mux.HandleFunc("POST "+pathAppConfirm, h.appConfirm)
	h.mux.HandleFunc("POST "+pathMerged, h.closeMerged)
	h.mux.HandleFunc("GET "+pathDetails, h.detailsPage)
	h.mux.HandleFunc("POST "+pathDetails, h.details)
	h.mux.HandleFunc("GET "+pathKeyNew, h.keyNewPage)
	h.mux.HandleFunc("POST "+pathKeyNew, h.keyNew)
	h.mux.HandleFunc("GET "+pathKeyRemove, h.keyRemovePage)
	h.mux.HandleFunc("POST "+pathKeyRemove, h.keyRemove)
	h.mux.HandleFunc("GET "+pathAppPasswordNew, h.appPasswordPage)
	h.mux.HandleFunc("POST "+pathAppPasswordNew, h.appPassword)
	h.mux.HandleFunc("GET "+pathAppPasswordRevoke, h.appRevokePage)
	h.mux.HandleFunc("POST "+pathAppPasswordRevoke, h.appRevoke)
	h.mux.HandleFunc("GET "+pathSystemNew, h.systemNewPage)
	h.mux.HandleFunc("POST "+pathSystemNew, h.systemNew)
	h.mux.HandleFunc("GET "+pathSystemRemove, h.systemRemovePage)
	h.mux.HandleFunc("POST "+pathSystemRemove, h.systemRemove)
	h.mux.HandleFunc("GET "+pathSessionsEnd, h.sessionsEndPage)
	h.mux.HandleFunc("POST "+pathSessionsEnd, h.sessionsEnd)
	h.mux.HandleFunc("GET "+pathRestore, h.restoreForm)
	h.mux.HandleFunc("POST "+pathRestore, h.restore)
	h.mux.HandleFunc("GET "+pathApprove, h.approvalsPage)
	h.mux.HandleFunc("GET "+pathApproveChanged, h.approvalsChanged)
	h.mux.HandleFunc("POST "+pathApprove, h.answer)
	h.mux.HandleFunc("POST "+pathWindow, h.window)
	h.mux.HandleFunc("POST "+pathNotMe, h.disown)
	h.mux.HandleFunc("GET "+pathRequestNew, h.requestNewForm)
	h.mux.HandleFunc("POST "+pathRequestNew, h.requestCreate)
	h.mux.HandleFunc("GET "+pathRequest, h.requestView)
	h.mux.HandleFunc("POST "+pathCopy, h.requestCopy)
	h.mux.HandleFunc("GET "+pathHome+"{$}", h.account)
	return h, nil
}

// ownPasswords serves a page of own passwords that needs no session: it
// does not exist where people have only the password of the directory.
func (h *Handler) ownPasswords(page http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if info, err := h.coreInfo(r); err == nil && directoryOnly(info) {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		page(w, r)
	}
}

// directoryOnly reports a page whose people sign in only with the
// password of the directory and a 2FA code (SPEC §35.5).
func directoryOnly(info core.PortalInfo) bool { return info.DirectoryCode && !info.OwnPasswords }

// usernameHints are the ready hints under the user name (SPEC §40.5).
var usernameHints = map[string]string{core.HintComputer: "portal.username.hint.computer", core.HintSupport: "portal.username.hint.support",
	core.HintApps: "portal.username.hint.apps"}

// UsernameHint is the hint under the user name on the pages without a
// session: the same to everybody, whatever is typed; empty without one.
func (p *page) UsernameHint() string {
	switch p.info.UsernameHint {
	case core.HintNone:
		return ""
	case core.HintCustom:
		return p.info.UsernameHintText[p.Lang]
	}
	return p.T(cmp.Or(usernameHints[p.info.UsernameHint], usernameHints[core.HintSupport]))
}

// Patterns lists the routes of the user page as registered ("GET /password").
func (h *Handler) Patterns() []string { return h.mux.Patterns() }

// Renderer returns the renderer of the pages (tests).
func (h *Handler) Renderer() *ui.Renderer { return h.render }

// ServeHTTP serves a request that passed the checks of web.Server.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// An address that is not in its plain form is not redirected: the
	// redirect of net/http would carry a text of its own.
	if _, pattern := h.mux.Handler(r); pattern == "" || path.Clean(r.URL.Path) != r.URL.Path {
		// An unknown address, or a known one with another method.
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.mux.ServeHTTP(w, r)
}

// caller describes the browser of a request for the core.
func (h *Handler) caller(r *http.Request) core.Caller {
	who := core.Caller{Addr: web.ClientAddr(r), Proxy: web.ClientIsProxy(r), Agent: r.UserAgent()}
	who.Session, who.CSRF = h.cookies.Session(r)
	return who
}

// anonymous is the caller without its session, for the calls before
// sign-in.
func (h *Handler) anonymous(r *http.Request) core.Caller {
	return core.Caller{Addr: web.ClientAddr(r), Proxy: web.ClientIsProxy(r), Agent: r.UserAgent()}
}

// coreInfo returns the texts and the password rules, a little stale at
// most.
func (h *Handler) coreInfo(r *http.Request) (core.PortalInfo, error) {
	h.mu.Lock()
	info, fresh := h.info, h.now().Sub(h.infoAt) < infoTTL && h.infoAt != (time.Time{})
	h.mu.Unlock()
	if fresh {
		return info, nil
	}
	info, err := h.core.PortalInfo(r.Context(), h.anonymous(r))
	if err != nil {
		return core.PortalInfo{}, err
	}
	h.mu.Lock()
	h.info, h.infoAt = info, h.now()
	h.mu.Unlock()
	return info, nil
}

// page is the data every page of the user page has.
type page struct {
	*ui.Page
	// Org is the name of the organization from the settings; empty when
	// none is set or the core did not say.
	Org string
	// Support is the line about the IT support.
	Support string
	// Home is where the names in the header lead: the account with a
	// session, the sign-in without one or from a step of the sign-in
	// (SPEC §32.7).
	Home string
	// Sub is the line under the lettering on the steps of the sign-in.
	Sub string
	// Terms is the address of the rules of use; empty = no link.
	Terms string
	// NoticeLink shows the link to the data processing notice on the pages
	// after the sign-in: a version is in force.
	NoticeLink bool
	// CSRF is the hidden field of the forms of a session.
	CSRF string
	// Trusted is the key of the browser the script keeps for the next
	// sign-ins (SPEC §39.2), on the pages a sign-in leads to; nil for one
	// that goes with the session.
	Trusted *core.TrustedBrowser
	// Error is a message above the form; Notice says what the action that
	// led to the page did.
	Error  string
	Notice string

	// info is the answer of the core; ready is false when it did not
	// answer.
	info  core.PortalInfo
	ready bool
}

// BrowserDays tells the script of the sign-in form that the core keeps the
// browsers of people (SPEC §39.2).
func (p *page) BrowserDays() int { return p.info.BrowserDays }

// SignInStep reports a step of the sign-in: the card begins with the
// lettering, and the header has only the name of the organization (SPEC
// §41.2).
func (p *page) SignInStep() bool { return p.Body == signInClass }

// SignedIn reports a page of a session the core confirmed that waits for no
// step: only these have the mark in the header (SPEC §41.2).
func (p *page) SignedIn() bool { return p.CSRF != "" && p.Home == pathHome }

// Ready reports that the core described the user page: without it no
// form can work.
func (p *page) Ready() bool { return p.ready }

// eyeView is the button that shows a password while it is typed.
type eyeView struct {
	// Target is the id of the password field.
	Target string
	Show   string
	Hide   string
}

// Eye returns the button of the password field target.
func (p *page) Eye(target string) eyeView {
	return eyeView{Target: target, Show: p.T("portal.password.show"), Hide: p.T("portal.password.hide")}
}

// start begins a page: the language, the theme, the name of the
// organization and the support line.
func (h *Handler) start(w http.ResponseWriter, r *http.Request, titleKey string) *page {
	p := &page{Page: h.render.NewPage(r, h.cookies.FormToken(w, r))}
	p.Body, p.Look = bodyClass, lookOf(core.PortalInfo{})
	p.Support = p.T("portal.support.none")
	p.Home = pathSignIn
	if id, _ := h.cookies.Session(r); id != "" && !stepPaths[r.URL.Path] {
		p.Home = pathHome
	}
	p.Sub = p.T("portal.sub.vault")
	info, err := h.coreInfo(r)
	if err != nil {
		h.quiet.Warn("the core did not describe the user page", "err", err)
	} else {
		p.info, p.ready = info, true
		p.NamePassword(info.DirectoryPassword)
		p.Org = info.OrgName
		if info.SupportContacts != "" {
			p.Support = p.T("portal.support.contacts", "contacts", info.SupportContacts)
		}
		// The core checks the address; an address of another kind is not
		// linked all the same.
		if strings.HasPrefix(info.TermsURL, "https://") {
			p.Terms = info.TermsURL
		}
		p.NoticeLink = info.Notice > 0
		p.Sub = subtitle(p.Page, info)
		p.Look = lookOf(info)
		if info.Install {
			p.offerInstall(w)
		}
	}
	p.setTitle(p.T(titleKey))
	return p
}

// Classes of the body of a page: look carries the colors, portal the
// rules of the user page. The two steps of the sign-in have the name of
// the organization in the middle and the card on a strap (SPEC §40.2).
const (
	bodyClass   = "portal look"
	signInClass = bodyClass + " sign-in"
)

// lookOf is the look the core sent. A value the page does not know, or
// none while the core does not answer, becomes the default one.
func lookOf(info core.PortalInfo) *ui.Look {
	pick := func(value string, known []string) string {
		if slices.Contains(known, value) {
			return value
		}
		return known[0]
	}
	return &ui.Look{Style: pick(info.Style, core.PageStyles), Color: pick(info.Color, core.PageColors),
		Background: pick(info.Background, core.PageBackgrounds)}
}

// stepPaths are the pages of the steps of a sign-in: the header leads
// from them to the sign-in, never past a step.
var stepPaths = map[string]bool{pathCode: true, pathNew: true, pathNoticeStep: true}

// subtitle is the line under the lettering of the sign-in: the one set
// in [web.portal] subtitle for the language of the page, else the one of
// the mode (SPEC §32.7).
func subtitle(p *ui.Page, info core.PortalInfo) string {
	if s := info.Subtitle[p.Lang]; s != "" {
		return s
	}
	if info.Standalone {
		return p.T("portal.sub.standalone")
	}
	return p.T("portal.sub.vault")
}

// setTitle names the document: the page and the organization (SPEC
// §41.2).
func (p *page) setTitle(title string) {
	p.Title = title
	if p.Org != "" {
		p.Title += " · " + p.Org
	}
}

// stepPath is where a session that waits for a step belongs.
func stepPath(step string) string {
	switch step {
	case core.StepSetPassword:
		return pathNew
	case core.StepTOTP:
		return pathCode
	case core.StepNotice:
		return pathNoticeStep
	case core.StepConnectApp:
		return pathApp
	}
	return pathHome
}

// directoryPaths are the pages of a session the password of the directory
// opened, and dataPaths those of the personal data section, which it has
// where nobody has an own password; every other page belongs to own
// passwords and does not exist for it (SPEC §35.4, §35.5). A session with
// the whole page (SPEC §35.7) lacks only the page that connects 2FA: it is
// connected, or there would be no session.
var (
	directoryPaths = map[string]bool{pathHome: true, pathMerged: true, pathNoticeStep: true, pathApprove: true, pathWindow: true, pathNotMe: true,
		pathSystemNew: true, pathSystemRemove: true, pathSessionsEnd: true}
	dataPaths = map[string]bool{pathRequestNew: true, pathRequest: true, pathCopy: true}
)

// opens reports whether the page at path exists for a session.
func opens(sess core.PortalSession, path string) bool {
	switch {
	case !sess.DirectoryPassword:
		return true
	case sess.WholePage:
		return path != pathApp
	}
	return directoryPaths[path] || sess.PersonalData && dataPaths[path]
}

// extend asks the core for the session of the browser, which extends it,
// and gives the browser the cookie that replaces the one it sent (SPEC
// §36.6). The other calls of the request keep the replaced one: it stays
// in force until the browser uses the new one.
func (h *Handler) extend(w http.ResponseWriter, r *http.Request, who core.Caller) (core.PortalSession, error) {
	sess, err := h.core.PortalSession(r.Context(), who)
	if err == nil {
		h.replace(w, sess)
	}
	return sess, err
}

// replace gives the browser the cookie the core made for a session.
func (h *Handler) replace(w http.ResponseWriter, sess core.PortalSession) {
	if sess.NewSession != "" {
		h.cookies.SetSessionID(w, sess.NewSession)
	}
}

// session returns the caller of a browser whose session waits for one of
// steps. Without a session it sends the browser to the sign-in page; with one
// that waits for another step, to the page of that step. ok is false
// when the answer is written.
func (h *Handler) session(w http.ResponseWriter, r *http.Request, steps ...string) (who core.Caller, sess core.PortalSession, ok bool) {
	who = h.caller(r)
	if who.Session == "" {
		web.Redirect(w, pathSignIn)
		return who, sess, false
	}
	sess, err := h.extend(w, r, who)
	if err != nil {
		h.refused(w, r, err)
		return who, sess, false
	}
	if !opens(sess, r.URL.Path) {
		h.Fail(w, r, http.StatusNotFound)
		return who, sess, false
	}
	if !slices.Contains(steps, sess.Step) {
		web.Redirect(w, stepPath(sess.Step))
		return who, sess, false
	}
	return who, sess, true
}

// refused answers a call the core refused or could not serve: an ended
// session leads to the sign-in page, anything else to the page of the
// failure.
func (h *Handler) refused(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, core.ErrSession):
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=ended")
	case errors.Is(err, core.ErrCSRF):
		h.Fail(w, r, http.StatusForbidden)
	case errors.Is(err, core.ErrForbidden):
		// The session waits for another step than the call belongs to.
		web.Redirect(w, pathHome)
	case errors.Is(err, core.ErrNotFound):
		h.Fail(w, r, http.StatusNotFound)
	case errors.Is(err, core.ErrUnavailable), errors.Is(err, core.ErrBusy), errors.Is(err, core.ErrStoreLocked):
		h.quiet.Warn("the core did not serve a call", "path", r.URL.Path, "err", err)
		h.Fail(w, r, http.StatusServiceUnavailable)
	default:
		h.quiet.Error("call of the core failed", "path", r.URL.Path, "err", err)
		h.Fail(w, r, http.StatusInternalServerError)
	}
}

// errorPage is the data of the page of a failure.
type errorPage struct {
	*page
	Heading  string
	Text     string
	Href     string
	LinkText string
}

// Fail writes the page of a refusal or a failure; web.Server calls it
// for the refusals of its own checks.
func (h *Handler) Fail(w http.ResponseWriter, r *http.Request, status int) {
	p := errorPage{page: h.start(w, r, "error.failed.title")}
	p.Back = pathHome
	title, text := "error.failed.title", "error.failed.text"
	switch status {
	case http.StatusNotFound:
		title, text = "error.notfound.title", "error.notfound.text"
	case http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusBadRequest:
		title, text = "error.refused.title", "error.refused.text"
	case http.StatusRequestEntityTooLarge:
		title, text = "error.toolarge.title", "error.toolarge.text"
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		title, text = "error.down.title", "portal.down"
	}
	p.Heading, p.Text = p.T(title), p.T(text)
	p.setTitle(p.Heading)
	p.Href, p.LinkText = pathHome, p.T("portal.error.account")
	if id, _ := h.cookies.Session(r); id == "" {
		p.Href, p.LinkText = pathSignIn, p.T("error.signin")
	}
	h.render.Render(w, status, "error", p)
}

// form parses the form of a request. It writes the refusal and returns
// false when the body is too large or not a form.
func (h *Handler) form(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.Fail(w, r, http.StatusRequestEntityTooLarge)
		} else {
			h.Fail(w, r, http.StatusBadRequest)
		}
		return false
	}
	return true
}

// sessionForm parses the form of a page behind a session, checks its
// token and returns the caller whose session waits for one of steps. ok
// is false when the answer is written.
func (h *Handler) sessionForm(w http.ResponseWriter, r *http.Request, steps ...string) (who core.Caller, sess core.PortalSession, ok bool) {
	if !h.form(w, r) {
		return who, sess, false
	}
	if h.caller(r).Session != "" && !h.cookies.CheckSessionToken(r, r.PostForm.Get("csrf")) {
		h.Fail(w, r, http.StatusForbidden)
		return who, sess, false
	}
	return h.session(w, r, steps...)
}

// otpField returns the 2FA code of a form: six digits, or nothing.
func otpField(r *http.Request) string {
	code := field(r, "otp", codeDigits)
	if len(code) != codeDigits {
		return ""
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return code
}

// field returns a form value without the spaces around it; a value
// longer than limit bytes counts as absent.
func field(r *http.Request, name string, limit int) string {
	v := strings.TrimSpace(r.PostForm.Get(name))
	if len(v) > limit {
		return ""
	}
	return v
}

// prefs stores the language and the theme the menu chose and returns to
// the page the menu was opened on.
func (h *Handler) prefs(w http.ResponseWriter, r *http.Request) {
	if !h.form(w, r) {
		return
	}
	if !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")) {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	ui.ApplyPrefs(w, r.PostForm.Get("lang"), r.PostForm.Get("theme"))
	web.Redirect(w, ui.SafeBack(r.PostForm.Get("back")))
}
