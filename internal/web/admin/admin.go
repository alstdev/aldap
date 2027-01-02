// Package admin is the administrator panel (SPEC §21): its routes, pages
// and forms. Every page is built from the answers of the core; the panel
// decides nothing itself. Roles, sessions, the 2FA code and the limits of
// sign-in are checked by the core on every call.
package admin

import (
	"context"
	"embed"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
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

// Core is what the panel needs from the core (core.Client implements it).
type Core interface {
	AdminInfo(ctx context.Context, who core.Caller) (core.Info, error)
	AdminLogin(ctx context.Context, who core.Caller, kind, username, password, code, key string) (core.Login, error)
	// AdminChallenge and AdminProof keep the session with the key of the
	// browser (SPEC §33.7).
	AdminChallenge(ctx context.Context, who core.Caller, action, digest string) (core.Challenge, error)
	AdminProof(ctx context.Context, who core.Caller, challenge, signature string) (core.Proof, error)
	// AdminPermitRequest asks for the permission of the server for the
	// session and AdminConfig shows the configuration in force with it
	// (SPEC §33.3, §33.4).
	AdminPermitRequest(ctx context.Context, who core.Caller, kind, challenge, signature string) (core.Permit, error)
	AdminConfig(ctx context.Context, who core.Caller) (core.ConfigView, error)
	AdminConfigChanges(ctx context.Context, who core.Caller, q core.ChangesQuery) (core.ValueChanges, error)
	// AdminConfigKey reads one key for the page that changes it; the
	// draft calls keep what the administrator types and apply it; and
	// AdminConfigReset returns a key to the value of the file (SPEC
	// §33.6).
	AdminConfigKey(ctx context.Context, who core.Caller, key string) (core.KeyInfo, error)
	AdminDraft(ctx context.Context, who core.Caller) (core.Draft, error)
	AdminGuides(ctx context.Context, who core.Caller) ([]string, error)
	AdminGuideSeen(ctx context.Context, who core.Caller, name string) error
	AdminDraftSave(ctx context.Context, who core.Caller, key, value string, drop bool) (core.Draft, error)
	AdminDraftDelete(ctx context.Context, who core.Caller) error
	AdminDraftReview(ctx context.Context, who core.Caller) (core.Draft, error)
	AdminDraftApply(ctx context.Context, who core.Caller, digest, challenge, signature string) (core.DraftApplied, error)
	AdminChangeRequest(ctx context.Context, who core.Caller, digest, challenge, signature string) (core.ChangeRequest, error)
	AdminConfigReset(ctx context.Context, who core.Caller, key string) error
	// AdminDraftReturn puts that return into the draft: the return of a
	// critical key is confirmed on the server.
	AdminDraftReturn(ctx context.Context, who core.Caller, key string) error
	AdminSession(ctx context.Context, who core.Caller) (core.SessionInfo, error)
	AdminLogout(ctx context.Context, who core.Caller) error
	AdminLinkCheck(ctx context.Context, who core.Caller, username, link string) (core.LinkSteps, error)
	AdminLinkPassword(ctx context.Context, who core.Caller, username, link, password, code string) (bool, error)
	AdminLinkAppStart(ctx context.Context, who core.Caller, username, link string) (core.Enrolment, error)
	AdminLinkAppConfirm(ctx context.Context, who core.Caller, username, link, code string) error
	AdminConsoleAccount(ctx context.Context, who core.Caller) (core.ConsoleAccount, error)
	AdminSessionsEnd(ctx context.Context, who core.Caller, session string) error
	AdminConsolePassword(ctx context.Context, who core.Caller, current, code, password string) error
	AdminOverview(ctx context.Context, who core.Caller) (core.Overview, error)
	AdminHeld(ctx context.Context, who core.Caller, profile string) (core.HeldSnapshot, error)
	AdminUsers(ctx context.Context, who core.Caller, q core.UserQuery) (core.UserPage, error)
	AdminUser(ctx context.Context, who core.Caller, account string) (core.UserCard, error)
	AdminLocks(ctx context.Context, who core.Caller) ([]core.Lock, error)
	AdminBlocks(ctx context.Context, who core.Caller) ([]core.Block, error)
	Approvals(ctx context.Context, who core.Caller) ([]core.Approval, error)
	CancelApproval(ctx context.Context, who core.Caller, id string) error
	AdminEvents(ctx context.Context, who core.Caller, q core.EventQuery) (core.EventList, error)
	AdminSignins(ctx context.Context, who core.Caller, q core.SigninQuery) (core.SigninList, error)
	AdminSigninExport(ctx context.Context, who core.Caller, q core.SigninQuery, code string) (core.SigninList, error)
	AdminApps(ctx context.Context, who core.Caller) ([]core.App, error)
	AdminAppNames(ctx context.Context, who core.Caller) ([]core.AppName, error)
	AdminApp(ctx context.Context, who core.Caller, name string) (core.AppPage, error)
	AdminTechLogins(ctx context.Context, who core.Caller) ([]core.TechLogin, error)
	AdminAppTest(ctx context.Context, who core.Caller, name string, req core.AppTest) (core.AppTestResult, error)
	AdminAdmins(ctx context.Context, who core.Caller) ([]core.Admin, error)
	AdminLostAdmins(ctx context.Context, who core.Caller) ([]core.LostAdmin, error)
	AdminConfirmLost(ctx context.Context, who core.Caller, keys []string) ([]string, error)
	AdminHeldNames(ctx context.Context, who core.Caller) ([]core.HeldName, error)
	AdminDecideNames(ctx context.Context, who core.Caller, as string, names []core.NamePair) (core.NamesDecided, error)
	AdminSettings(ctx context.Context, who core.Caller) (core.Settings, error)
	AdminStepUp(ctx context.Context, who core.Caller, code string) error
	AdminBlock(ctx context.Context, who core.Caller, account, reason string, until *time.Time) error
	AdminUnblock(ctx context.Context, who core.Caller, account string) error
	AdminUserLink(ctx context.Context, who core.Caller, account string) (core.Link, error)
	AdminUserLinkRevoke(ctx context.Context, who core.Caller, account string) error
	AdminUserTOTPLink(ctx context.Context, who core.Caller, account string) (core.Link, error)
	AdminUserTOTPLinkRevoke(ctx context.Context, who core.Caller, account string) error
	AdminTOTPReset(ctx context.Context, who core.Caller, account string) error
	AdminPasswordRemove(ctx context.Context, who core.Caller, account string) error
	AdminAppPasswordRevoke(ctx context.Context, who core.Caller, account, profile string) error
	// AdminRequireChange asks for a new password of an account before its
	// next use (SPEC §31.9).
	AdminRequireChange(ctx context.Context, who core.Caller, account, kind, profile string) error
	AdminUnlock(ctx context.Context, who core.Caller, target, key, scope, profile string) error
	AdminCheckUpstreams(ctx context.Context, who core.Caller) error
	// AdminReload, AdminBackupNow and AdminStoreUnlock are the actions on
	// the service (SPEC §33.3); AdminAdminLinkRevoke cancels a console
	// link.
	AdminReload(ctx context.Context, who core.Caller) error
	AdminBackupNow(ctx context.Context, who core.Caller) (core.BackupCopy, error)
	AdminStoreUnlock(ctx context.Context, who core.Caller) (core.Store, error)
	AdminAdminLinkRevoke(ctx context.Context, who core.Caller, account string) error
	// AdminRecording, AdminRecord, AdminRecordingFile and AdminReplay
	// serve the recording of the client searches of an application
	// (level 3; the file also asks for a fresh code).
	AdminRecording(ctx context.Context, who core.Caller, app string) (core.Recording, error)
	AdminRecord(ctx context.Context, who core.Caller, app string, on bool) error
	AdminRecordingFile(ctx context.Context, who core.Caller, app string, index int) (io.ReadCloser, error)
	AdminReplay(ctx context.Context, who core.Caller, app string, index int) (core.ReplayReport, error)
	// AdminDiagnostics opens the diagnostic bundle of the core (level 3
	// with a fresh code).
	AdminDiagnostics(ctx context.Context, who core.Caller) (io.ReadCloser, error)
	// AdminBreached reads the state of the lists of breached passwords;
	// AdminBreachedUpdate downloads the lists by link now.
	AdminBreached(ctx context.Context, who core.Caller) (core.BreachedStatus, error)
	AdminBreachedUpdate(ctx context.Context, who core.Caller) error
	// AdminPasswordExpiry lists the passwords whose age ends soon or
	// ended.
	AdminPasswordExpiry(ctx context.Context, who core.Caller, q core.ExpiryQuery) (core.PasswordExpiryList, error)
	// AdminInactivity lists the lock for inactivity; AdminRestoreAccess
	// gives an account or its access to an application back.
	AdminInactivity(ctx context.Context, who core.Caller, q core.InactivityQuery) (core.InactivityList, error)
	AdminRestoreAccess(ctx context.Context, who core.Caller, account, profile string) error
	AdminGuard(ctx context.Context, who core.Caller) (core.Guard, error)
	AdminIndicators(ctx context.Context, who core.Caller) ([]core.Indicator, error)
	AdminLock(ctx context.Context, who core.Caller, target, key string, d time.Duration, reason string) (core.Lock, error)
	AdminSetLockdown(ctx context.Context, who core.Caller, on bool) error
	AdminLearn(ctx context.Context, who core.Caller, d time.Duration) (time.Time, error)
	AdminSync(ctx context.Context, who core.Caller, profile string) error
	AdminTransition(ctx context.Context, who core.Caller, profile string, until *time.Time) error
	AdminAppForm(ctx context.Context, who core.Caller) (core.AppForm, error)
	AdminAppCreate(ctx context.Context, who core.Caller, req core.AppRequest) (core.AppPassword, error)
	AdminAppUpdate(ctx context.Context, who core.Caller, name string, req core.AppRequest) (core.App, error)
	AdminAppEdit(ctx context.Context, who core.Caller, name string, req core.AppValues) (core.App, error)
	AdminAppDelete(ctx context.Context, who core.Caller, name string) error
	AdminAppPassword(ctx context.Context, who core.Caller, name string) (core.AppPassword, error)
	AdminAppExport(ctx context.Context, who core.Caller, name string) (core.AppExport, error)
	AdminNoticeClose(ctx context.Context, who core.Caller, fingerprint string) error
	AdminNoticeReset(ctx context.Context, who core.Caller, fingerprint string) error
	AdminAdminLink(ctx context.Context, who core.Caller, account string) (core.Link, error)
	AdminSettingsPut(ctx context.Context, who core.Caller, in core.SettingsUpdate) (core.Settings, error)
	AdminHeldDecide(ctx context.Context, who core.Caller, profile, decision, id string) error

	// The own directory (standalone).
	AdminDirInfo(ctx context.Context, who core.Caller) (core.DirInfo, error)
	AdminDirOUs(ctx context.Context, who core.Caller) ([]core.DirOU, error)
	AdminDirOUCreate(ctx context.Context, who core.Caller, in core.DirOUInput) (core.DirOU, error)
	AdminDirOUUpdate(ctx context.Context, who core.Caller, id string, in core.DirOUInput) (core.DirOU, error)
	AdminDirOUDelete(ctx context.Context, who core.Caller, id string, version *int64, code string) error
	AdminDirEntries(ctx context.Context, who core.Caller, q core.DirEntryQuery) (core.DirEntries, error)
	AdminDirUser(ctx context.Context, who core.Caller, id string) (core.DirUserCard, error)
	AdminDirUserChanges(ctx context.Context, who core.Caller, id, before string, limit int) (core.CardChanges, error)
	AdminDirUserCreate(ctx context.Context, who core.Caller, in core.DirUserInput) (core.DirUser, error)
	AdminDirUserUpdate(ctx context.Context, who core.Caller, id string, in core.DirUserInput) (core.DirUser, error)
	AdminDirUserDelete(ctx context.Context, who core.Caller, id string, version *int64, code string) (core.DirUser, error)
	AdminDirUserRestore(ctx context.Context, who core.Caller, id string) (core.DirUser, error)
	AdminDirUserGroups(ctx context.Context, who core.Caller, id, join, leave string) (core.DirUser, error)
	AdminDirBulkCheck(ctx context.Context, who core.Caller, action string, ids []string) (core.DirBulkCheck, error)
	AdminDirBulk(ctx context.Context, who core.Caller, action string, ids []string, confirm, code string) (core.DirBulkResult, error)
	AdminDirGroups(ctx context.Context, who core.Caller, q core.DirGroupQuery) (core.DirGroups, error)
	AdminDirGroup(ctx context.Context, who core.Caller, id string, page int) (core.DirGroupCard, error)
	AdminDirGroupCreate(ctx context.Context, who core.Caller, in core.DirGroupInput) (core.DirGroup, error)
	AdminDirGroupUpdate(ctx context.Context, who core.Caller, id string, in core.DirGroupInput) (core.DirGroup, error)
	AdminDirGroupMembers(ctx context.Context, who core.Caller, id, add, remove string) (core.DirGroup, error)
	AdminDirGroupDelete(ctx context.Context, who core.Caller, id string, version *int64, code string) (core.DirGroup, error)
	AdminDirGroupRestore(ctx context.Context, who core.Caller, id string) (core.DirGroup, error)
	AdminDirFields(ctx context.Context, who core.Caller, kind string) ([]core.DirField, error)
	AdminDirField(ctx context.Context, who core.Caller, name string) (core.DirField, error)
	AdminDirFieldCreate(ctx context.Context, who core.Caller, in core.DirFieldInput) (core.DirField, error)
	AdminDirFieldUpdate(ctx context.Context, who core.Caller, name string, in core.DirFieldInput) (core.DirField, error)
	AdminDirFieldDelete(ctx context.Context, who core.Caller, name string, confirm *int, code string) (core.DirField, error)
	AdminDirFieldRestore(ctx context.Context, who core.Caller, name string) (core.DirField, error)
	AdminImportInfo(ctx context.Context, who core.Caller) (core.ImportInfo, error)
	AdminImportCheck(ctx context.Context, who core.Caller, in core.ImportInput) (core.ImportCheck, error)
	AdminImportKept(ctx context.Context, who core.Caller, id string) (core.ImportCheck, error)
	AdminImport(ctx context.Context, who core.Caller, id, confirm, code string) (core.ImportCheck, error)
	AdminImportCapture(ctx context.Context, who core.Caller, until *time.Time) (core.ImportInfo, error)

	// Personal data (SPEC §27.1).
	AdminNotice(ctx context.Context, who core.Caller) (core.NoticeAdmin, error)
	AdminNoticeDraft(ctx context.Context, who core.Caller, texts core.NoticeTexts) (core.NoticeAdmin, error)
	AdminNoticePublish(ctx context.Context, who core.Caller, version int, code string) (core.NoticeVersion, error)
	AdminNoticeCurrent(ctx context.Context, who core.Caller, lang string) (core.Notice, error)
	AdminNoticeFile(ctx context.Context, who core.Caller, lang string) ([]byte, error)
	AdminNoticeUnread(ctx context.Context, who core.Caller, page int) (core.NoticeUnread, error)
	AdminNoticeUnreadCSV(ctx context.Context, who core.Caller, code string) ([]byte, error)
	AdminAcknowledgements(ctx context.Context, who core.Caller, version int, account, code string) ([]byte, error)
	AdminRequests(ctx context.Context, who core.Caller, state string) (core.DataRequests, error)
	AdminRequest(ctx context.Context, who core.Caller, id string) (core.DataRequest, error)
	AdminRequestRegister(ctx context.Context, who core.Caller, in core.DataRequestNew) (core.DataRequest, error)
	AdminRequestClose(ctx context.Context, who core.Caller, id, outcome, answer string) (core.DataRequest, error)
	AdminCopyForm(ctx context.Context, who core.Caller, id, lang, code string) (core.DataRequest, error)
	AdminCopyFile(ctx context.Context, who core.Caller, id, code string) ([]byte, error)
	AdminPlanned(ctx context.Context, who core.Caller) (core.PlannedView, error)
	AdminPostpone(ctx context.Context, who core.Caller, id string, days int, reason string) (core.Planned, error)
	AdminConfirmHeld(ctx context.Context, who core.Caller, token, code string) (core.HeldResult, error)
	AdminBreaches(ctx context.Context, who core.Caller) (core.Breaches, error)
	AdminBreach(ctx context.Context, who core.Caller, id string) (core.Breach, error)
	AdminBreachCreate(ctx context.Context, who core.Caller, in core.BreachFacts) (core.Breach, error)
	AdminBreachUpdate(ctx context.Context, who core.Caller, id string, in core.BreachFacts) (core.Breach, error)
	AdminBreachClose(ctx context.Context, who core.Caller, id, summary string) (core.Breach, error)
	AdminRegister(ctx context.Context, who core.Caller, lang, code string) ([]byte, error)
	AdminCompliance(ctx context.Context, who core.Caller) (core.Compliance, error)
	AdminRecipients(ctx context.Context, who core.Caller) (core.Recipients, error)
	AdminMarkBackup(ctx context.Context, who core.Caller) (core.Mark, error)
	// AdminUserLog reads the log of actions with personal data; it exists
	// with any storage.
	AdminUserLog(ctx context.Context, who core.Caller, account string, page int) (core.PrivacyLog, error)
	AdminLogSeals(ctx context.Context, who core.Caller) (core.LogSeals, error)
	AdminVerifyLog(ctx context.Context, who core.Caller) (core.LogCheck, error)
}

// Paths of the panel.
const (
	pathHome     = "/"
	pathSignIn   = "/sign-in"
	pathSignOut  = "/sign-out"
	pathConnect  = "/connect"
	pathConfirm  = "/connect/confirm"
	pathLinkPass = "/connect/password"

	pathUsers    = "/users"
	pathUser     = "/users/card"
	pathLocks    = "/locks"
	pathEvents   = "/events"
	pathApps     = "/apps"
	pathAdmins   = "/admins"
	pathSettings = "/settings"
	pathLicenses = "/licenses"
)

// infoTTL is how long the mode and the account kinds of the core are
// kept between requests.
const infoTTL = 30 * time.Second

// Options wire a Handler.
type Options struct {
	Core   Core
	Logger *slog.Logger
	// Now is the clock of the pages (default time.Now).
	Now func() time.Time
	// Version is the version of aldap-web; the bottom line shows it when
	// it differs from the version of the core (SPEC §21.3).
	Version string
	// Origin is the address of the panel as people open it (base_url):
	// a created console link is given as an address of /connect.
	Origin string
}

// Handler serves the administrator panel.
type Handler struct {
	core Core
	log  *slog.Logger
	// quiet is log for the lines a request without a session can cause
	// (SPEC §49.4).
	quiet   *slog.Logger
	now     func() time.Time
	version string
	origin  string
	render  *ui.Renderer
	cookies web.Cookies
	mux     *web.Routes

	mu     sync.Mutex
	info   core.Info
	infoAt time.Time
}

// parsedPages parses the pages of the program once: they do not change.
var parsedPages = sync.OnceValues(func() (*ui.PageSet, error) {
	pages, err := fs.Sub(templates, "templates")
	if err != nil {
		return nil, err
	}
	return ui.ParsePages(pages, ui.IconsConsole)
})

// New builds the panel.
func New(o Options) (*Handler, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	h := &Handler{core: o.Core, log: o.Logger, quiet: applog.EveryMinute(o.Logger, o.Now), now: o.Now, version: shownVersion(o.Version), origin: o.Origin, cookies: web.NewCookies("admin")}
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
	h.mux.HandleFunc("POST "+ui.PrefsPath, h.prefs)
	h.mux.HandleFunc("GET "+pathSignIn, h.signInPage)
	h.mux.HandleFunc("POST "+pathSignIn, h.signIn)
	h.mux.HandleFunc("POST "+pathSignOut, h.signOut)
	h.mux.HandleFunc("POST "+pathChallenge, h.sessionChallenge)
	h.mux.HandleFunc("POST "+pathProof, h.sessionProof)
	h.mux.HandleFunc("GET "+pathConnect, h.connectPage)
	h.mux.HandleFunc("POST "+pathConnect, h.connectStart)
	h.mux.HandleFunc("POST "+pathLinkPass, h.connectPassword)
	h.mux.HandleFunc("POST "+pathConfirm, h.connectConfirm)
	h.mux.HandleFunc("GET "+pathAccount, h.account)
	h.mux.HandleFunc("POST "+pathAccountPassword, h.accountPassword)
	h.mux.HandleFunc("POST "+pathAccountSessions, h.accountSessions)
	h.mux.HandleFunc("GET "+pathHome+"{$}", h.overview)
	h.mux.HandleFunc("GET "+pathUsers, h.users)
	h.mux.HandleFunc("GET "+pathUser, h.user)
	h.mux.HandleFunc("GET "+pathPasswordAge, h.passwordAge)
	h.mux.HandleFunc("GET "+pathInactivity, h.inactivity)
	h.mux.HandleFunc("GET "+pathHeld, h.heldNames)
	h.mux.HandleFunc("POST "+pathHeld, h.heldNamesDecide)
	h.mux.HandleFunc("GET "+pathLocks, h.locks)
	h.mux.HandleFunc("GET "+pathEvents, h.events)
	h.mux.HandleFunc("POST "+pathEventsExport, h.eventsExport)
	h.mux.HandleFunc("GET "+pathApps, h.apps)
	h.mux.HandleFunc("GET "+pathApp, h.app)
	h.mux.HandleFunc("GET "+pathTechLogins, h.techLogins)
	h.mux.HandleFunc("POST "+pathAppTest, h.appTest)
	h.mux.HandleFunc("POST "+pathAppGuide, h.guideSeen)
	h.mux.HandleFunc("GET "+pathAdmins, h.admins)
	h.mux.HandleFunc("GET "+pathSettings, h.settings)
	h.mux.HandleFunc("GET "+pathConfig, h.config)
	h.mux.HandleFunc("GET "+pathConfigChanges, h.configChanges)
	h.mux.HandleFunc("GET "+pathConfigEdit, h.configEdit)
	h.mux.HandleFunc("POST "+pathConfigReset, h.configReset)
	h.mux.HandleFunc("GET "+pathDraft, h.draft)
	h.mux.HandleFunc("POST "+pathDraftSave, h.draftSave)
	h.mux.HandleFunc("POST "+pathDraftReview, h.draftReview)
	h.mux.HandleFunc("POST "+pathDraftApply, h.draftApply)
	h.mux.HandleFunc("POST "+pathDraftChange, h.draftChange)
	h.mux.HandleFunc("POST "+pathDraftDelete, h.draftDelete)
	h.mux.HandleFunc("POST "+pathPermit, h.permitRequest)
	h.mux.HandleFunc("GET "+pathLicenses, h.licenses)
	h.mux.HandleFunc("POST "+pathSettings, h.settingsSave)
	h.mux.HandleFunc("POST "+pathBreachedUpdate, h.breachedUpdate)
	h.mux.HandleFunc("POST "+pathBlock, h.block)
	h.mux.HandleFunc("POST "+pathUnblock, h.simple("unblocked", false, func(r *http.Request, who core.Caller, account string) error {
		return h.core.AdminUnblock(r.Context(), who, account)
	}))
	h.mux.HandleFunc("POST "+pathUserLink, h.userLink)
	h.mux.HandleFunc("POST "+pathLinkRevoke, h.simple("link-canceled", true, func(r *http.Request, who core.Caller, account string) error {
		return h.core.AdminUserLinkRevoke(r.Context(), who, account)
	}))
	h.mux.HandleFunc("POST "+pathTOTPLink, h.userTOTPLink)
	h.mux.HandleFunc("POST "+pathTOTPLinkRevoke, h.simple("link-canceled", false, func(r *http.Request, who core.Caller, account string) error {
		return h.core.AdminUserTOTPLinkRevoke(r.Context(), who, account)
	}))
	h.mux.HandleFunc("POST "+pathTOTPReset, h.simple("app-disconnected", false, func(r *http.Request, who core.Caller, account string) error {
		return h.core.AdminTOTPReset(r.Context(), who, account)
	}))
	h.mux.HandleFunc("POST "+pathPasswordRemove, h.simple("password-removed", true, func(r *http.Request, who core.Caller, account string) error {
		return h.core.AdminPasswordRemove(r.Context(), who, account)
	}))
	h.mux.HandleFunc("POST "+pathAppPasswordRevoke, h.appPasswordRevoke)
	h.mux.HandleFunc("POST "+pathRequireChange, h.requireChange)
	h.mux.HandleFunc("POST "+pathRestoreAccess, h.restoreAccess)
	h.mux.HandleFunc("POST "+pathUnlock, h.unlock)
	h.mux.HandleFunc("POST "+pathApprovalCancel, h.cancelApproval)
	h.mux.HandleFunc("POST "+pathLock, h.lock)
	h.mux.HandleFunc("POST "+pathLockdown, h.lockdown)
	h.mux.HandleFunc("POST "+pathLearn, h.learn)
	h.mux.HandleFunc("POST "+pathSyncNow, h.syncNow)
	h.mux.HandleFunc("POST "+pathCheck, h.checkNow)
	h.mux.HandleFunc("GET "+pathSync, h.syncReview)
	h.mux.HandleFunc("POST "+pathSync, h.syncDecide)
	h.mux.HandleFunc("POST "+pathTransition, h.transition)
	h.mux.HandleFunc("POST "+pathAdminLink, h.adminLink)
	h.serviceRoutes()
	h.recordRoutes()
	h.dirRoutes()
	h.groupRoutes()
	h.fieldRoutes()
	h.importRoutes()
	h.privacyRoutes()
	h.consoleRoutes()
	return h, nil
}

// Patterns lists the routes of the console as registered ("GET /users").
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

// coreInfo returns the mode and the account kinds, a little stale at most.
func (h *Handler) coreInfo(r *http.Request) (core.Info, error) {
	h.mu.Lock()
	info, fresh := h.info, h.now().Sub(h.infoAt) < infoTTL && h.infoAt != (time.Time{})
	h.mu.Unlock()
	if fresh {
		return info, nil
	}
	info, err := h.core.AdminInfo(r.Context(), h.anonymous(r))
	if err != nil {
		return core.Info{}, err
	}
	h.mu.Lock()
	h.info, h.infoAt = info, h.now()
	h.mu.Unlock()
	return info, nil
}

// plainPage is the data of a page before sign-in. It never names the
// mode of the service (SPEC §32.6).
type plainPage struct {
	*ui.Page
}

func (h *Handler) plain(w http.ResponseWriter, r *http.Request, titleKey string) plainPage {
	p := plainPage{Page: h.render.NewPage(r, h.cookies.FormToken(w, r))}
	p.Body = "centered"
	p.Title = p.T(titleKey) + " · " + p.T("brand.name")
	return p
}

// navItem is one entry of the main menu.
type navItem struct {
	Href    string
	Label   string
	Current bool
	// Alert is the text of the mark that an alert holds (SPEC §42.2).
	Alert string
}

// panelPage is the data of a page after sign-in.
type panelPage struct {
	*ui.Page
	Mode    string
	Account string
	// Role is the name of the role in the language of the page.
	Role string
	// CSRF is the hidden field of the forms of the session.
	CSRF string
	// ProofIn is the number of seconds after which the script of the
	// page signs the next challenge of the core with the key of the
	// browser (SPEC §33.7).
	ProofIn int
	// Trusted is the key of the browser the script keeps for the next
	// sign-ins (SPEC §39.2); nil for one that goes with the session.
	Trusted *core.TrustedBrowser
	Nav     []navItem
	// Error is a message above the content.
	Error string
	// Notice says what the action that led to the page did.
	Notice string
	// Version is the version of the core; WebVersion that of the panel
	// when it differs (SPEC §21.3). OnLicenses marks the page of the
	// licenses, which the bottom line leads to.
	Version    string
	WebVersion string
	OnLicenses bool
	// otherVersion reports versions of the core and the panel that
	// differ: the overview warns.
	otherVersion bool
	// Timer counts down the time a deletion or a mass action of the own
	// directory needs no 2FA code; nil when one is needed.
	Timer *timerView
	// Pinned lists the values saved in the console that do not apply
	// (SPEC §32.11); nil when there are none or the notice is closed.
	Pinned *pinnedView
	// Restricted marks a session whose console password is past its age
	// or must be changed (SPEC §31.9): the page of the own console
	// sign-in, without the menu. RestrictedText says why.
	Restricted     bool
	RestrictedText string
	// Permit is the permission of the server of a session of the role
	// admin (SPEC §33.4); nil for the other roles.
	Permit *permitView

	who  core.Caller
	sess core.SessionInfo
}

// shownVersion is a version as the bottom line writes it: 0.19.0, not
// v0.19.0.
func shownVersion(v string) string { return strings.TrimPrefix(strings.TrimSpace(v), "v") }

// pillsView is a row of filters with its label.
type pillsView struct {
	Label string
	Items []filterView
}

// Pills joins the filters of a page with their label for the template.
func (p *panelPage) Pills(label string, items []filterView) pillsView {
	return pillsView{Label: label, Items: items}
}

// Vault reports a mode with own passwords (vault or standalone): in proxy
// mode everything about them is hidden (SPEC §21.3).
func (p *panelPage) Vault() bool { return core.OwnPasswords(p.Mode) }

// navKeys is the main menu in its order; own marks the pages of the own
// directory, which exist in standalone only, privacy the section of
// personal data, which exists where it works, and admin the pages about
// the server, which the role admin alone sees (SPEC §42.1).
var navKeys = []struct {
	href, key           string
	own, privacy, admin bool
}{
	{href: pathHome, key: "nav.overview"}, {href: pathUsers, key: "nav.users"}, {href: pathDir, key: "nav.directory", own: true},
	{href: pathGroupList, key: "nav.groups", own: true}, {href: pathFieldList, key: "nav.fields", own: true},
	{href: pathImport, key: "nav.import", own: true, admin: true}, {href: pathLocks, key: "nav.locks"}, {href: pathEvents, key: "nav.events"},
	{href: pathApps, key: "nav.apps", admin: true}, {href: pathAdmins, key: "nav.admins", admin: true}, {href: pathPrivacy, key: "nav.privacy", privacy: true, admin: true},
	{href: pathSettings, key: "nav.settings", admin: true},
}

var roleKeys = map[string]string{core.RoleAdmin: "role.admin", core.RoleOperator: "role.operator", core.RoleViewer: "role.viewer"}

// panel starts a page of a signed-in administrator. Without a valid
// session it sends the browser to the sign-in page and returns false.
func (h *Handler) panel(w http.ResponseWriter, r *http.Request, titleKey string) (*panelPage, bool) {
	who := h.caller(r)
	if who.Session == "" {
		web.Redirect(w, pathSignIn)
		return nil, false
	}
	sess, err := h.core.AdminSession(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return nil, false
	}
	if restricted(sess) && !restrictedPath(r.URL.Path) {
		// The console password is past its age: the session opens the
		// change of it only.
		toAccount(w)
		return nil, false
	}
	p := &panelPage{Page: h.render.NewPage(r, h.cookies.FormToken(w, r)), Mode: sess.Mode, Account: sess.Account, CSRF: who.CSRF, who: who, sess: sess,
		ProofIn: sess.ProofIn, Trusted: sess.Trusted, Version: shownVersion(sess.Version)}
	p.who.Renewed = func(id string) {
		// A 2FA code confirmed an action: the next call of this page and
		// the browser go on with the new cookie (SPEC §43.8).
		h.cookies.SetSessionID(w, id)
		p.who.Session = id
	}
	if p.Version != h.version {
		p.WebVersion, p.otherVersion = h.version, true
	}
	p.NamePassword(sess.DirectoryPassword)
	p.Title = p.T(titleKey) + " · " + p.T("brand.name")
	if key, ok := roleKeys[sess.Role]; ok {
		p.Role = p.T(key)
	}
	if key, ok := doneKeys[r.URL.Query().Get("notice")]; ok && r.Method == http.MethodGet {
		p.Notice = p.T(key)
	}
	if restricted(sess) {
		// No menu, countdown or pinned notice: nothing else opens.
		p.Restricted, p.RestrictedText = true, restrictedText(p, sess.Cause)
		return p, true
	}
	p.Nav = p.nav(r.URL.Path)
	p.startTimer()
	p.pinned(r)
	p.permitOf(r)
	return p, true
}

// nav is the menu of the session on the page path; «Overview» has a mark
// while an alert holds (SPEC §42.2).
func (p *panelPage) nav(path string) []navItem {
	var out []navItem
	for _, n := range navKeys {
		if (n.own && !p.Standalone()) || (n.privacy && !p.sess.Privacy) || (n.admin && !p.Admin()) {
			continue
		}
		current := path == n.href || (n.href != pathHome && strings.HasPrefix(path, n.href+"/"))
		item := navItem{Href: n.href, Label: p.T(n.key), Current: current}
		if n.href == pathHome && len(p.sess.Alerts) > 0 {
			item.Alert = p.T("nav.alert")
		}
		out = append(out, item)
	}
	return out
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
	case errors.Is(err, core.ErrRole):
		h.failRole(w, r)
	case errors.Is(err, core.ErrForbidden):
		// The page is about the server: the role admin alone opens it
		// (SPEC §42.1).
		h.fail(w, r, http.StatusForbidden, "error.role.title", "error.role.page")
	case errors.Is(err, core.ErrNotFound):
		h.Fail(w, r, http.StatusNotFound)
	case errors.Is(err, core.ErrUnavailable), errors.Is(err, core.ErrBusy):
		h.quiet.Warn("the core did not serve a call", "path", r.URL.Path, "err", err)
		h.Fail(w, r, http.StatusServiceUnavailable)
	default:
		h.quiet.Error("call of the core failed", "path", r.URL.Path, "err", err)
		h.Fail(w, r, http.StatusInternalServerError)
	}
}

// errorPage is the data of the page of a failure.
type errorPage struct {
	plainPage
	Heading  string
	Text     string
	Href     string
	LinkText string
}

// Fail writes the page of a refusal or a failure; web.Server calls it
// for the refusals of its own checks.
func (h *Handler) Fail(w http.ResponseWriter, r *http.Request, status int) {
	title, text := "error.failed.title", "error.failed.text"
	switch status {
	case http.StatusNotFound:
		title, text = "error.notfound.title", "error.notfound.text"
	case http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusBadRequest:
		title, text = "error.refused.title", "error.refused.text"
	case http.StatusRequestEntityTooLarge:
		title, text = "error.toolarge.title", "error.toolarge.text"
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		title, text = "error.down.title", "error.down.text"
	}
	h.fail(w, r, status, title, text)
}

// failRole writes the page of a change only an administrator makes: the
// entry gives or has a role of the console.
func (h *Handler) failRole(w http.ResponseWriter, r *http.Request) {
	h.fail(w, r, http.StatusForbidden, "error.role.title", "error.role.text")
}

// fail writes the page of a refusal or a failure with these texts.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	p := errorPage{plainPage: plainPage{Page: h.render.NewPage(r, h.cookies.FormToken(w, r))}}
	p.Body, p.Back = "centered", pathHome
	p.Heading, p.Text = p.T(title), p.T(text)
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Href, p.LinkText = pathHome, p.T("error.home")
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

// field returns a form value without the spaces around it.
func field(r *http.Request, name string) string {
	return strings.TrimSpace(r.PostForm.Get(name))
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
