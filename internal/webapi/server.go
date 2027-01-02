package webapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/profile"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/useragent"
	"aldap/internal/vault"
)

// Request fields of the web containers. The session and the CSRF token
// travel in headers, so they never reach a URL or a log of one. The
// address and the browser of the person are given by the web container;
// the core takes them only from an authenticated web client (SPEC §20.2).
const (
	HeaderSession    = "X-Aldap-Session"
	HeaderCSRF       = "X-Aldap-Csrf"
	HeaderClientAddr = "X-Aldap-Client-Addr"
	// HeaderClientProxy is "1" when that address is one of the reverse
	// proxies of the web container, not the one of a person.
	HeaderClientProxy = "X-Aldap-Client-Proxy"
	// HeaderEgress tells what of the outgoing connections of the web
	// container is limited (internal/egress, SPEC §43.5).
	HeaderEgress      = "X-Aldap-Web-Egress"
	HeaderClientAgent = "X-Aldap-Client-Agent"
)

// MinTokenBytes is the shortest accepted token of a web client.
const MinTokenBytes = config.WebMinTokenBytes

// Sentinel errors.
var (
	// ErrTLSRequired refuses a listener without TLS: the web API is served
	// over TLS only, on loopback too.
	ErrTLSRequired = errors.New("webapi: the web listener needs TLS")
	// ErrBusy reports that no slot for a password check became free in time.
	ErrBusy = errors.New("webapi: too many sign-ins in progress")
)

// Bounds of a request.
const (
	maxBodyBytes     = 64 << 10
	maxPasswordBytes = 1024
	// hashSlots is how many password checks run at once; hashWait is how
	// long a sign-in waits for a slot.
	hashSlots = 2
	hashWait  = 5 * time.Second
	// sweepEvery is how often expired sessions and counters are dropped.
	sweepEvery = time.Minute
)

// Administrator roles, lowest first (SPEC §21.1).
var roleRank = map[string]int{config.RoleViewer: 1, config.RoleOperator: 2, config.RoleAdmin: 3}

// SecretResolver resolves a secret source (secret.Resolver implements it).
type SecretResolver interface {
	Resolve(secret.Source) (secret.Value, []secret.Warning, error)
}

// Options wire a Server to the process.
type Options struct {
	// Mode is server.mode: proxy or vault.
	Mode string
	// Version is the version of the core, told to a signed-in
	// administrator only (SPEC §21.3).
	Version string
	// Counters keeps the sign-in counters across restarts (nil = memory).
	Counters CounterStore
	// Directory checks the administrators from the directory (nil = only
	// the emergency administrator signs in).
	Directory Directory
	// Panel serves the calls of the administrator panel (nil = they answer
	// 503 unavailable).
	Panel Panel
	// Drafts keeps the drafts of the console and its values over keys of
	// the configuration file (nil = their calls answer 409 no_store).
	Drafts Drafts
	// Portal serves the calls of the user page (nil = sign-ins are refused
	// and the other calls answer 503 unavailable).
	Portal Portal
	// Own is the own directory of server.mode = standalone (nil elsewhere:
	// its calls answer 404).
	Own api.Directory
	// Privacy is the personal data section (nil without a store).
	// PrivacyOn reports whether the configuration in force has it (nil =
	// always); while it has not, its calls answer 404.
	Privacy   Privacy
	PrivacyOn func() bool
	Events    events.Sink
	Logger    *slog.Logger
	Now       func() time.Time
	// Rand is the source of session identifiers and CSRF tokens (default
	// crypto/rand).
	Rand io.Reader
	// Sleep waits d or until ctx ends (default a timer); a failed sign-in
	// is padded with it.
	Sleep func(ctx context.Context, d time.Duration)
	// Importer imports into the own directory (nil: the calls of the
	// Import page answer 404).
	Importer api.Importer
	// ImportSource describes the server of [migration] in force; nil, or
	// a nil answer, without one.
	ImportSource func() *ImportSource
	// MovedPasswords counts the moved users by their passwords (nil: the
	// Import page shows no counts).
	MovedPasswords func() (MovedPasswords, error)
	// SetCapture keeps the end of keeping passwords at sign-in in the
	// store; nil returns it to capture_until. migrate.ErrNoSource without
	// a server in [migration].
	SetCapture func(until *time.Time, by, ip string) error
	// Browsers records the trusted browsers (SPEC §39.2); nil without a
	// store.
	Browsers Browsers
	// Activity marks an action of an account of the directory (SPEC
	// §32.3): a sign-in, with console set for the admin console, and an
	// action that changes state; nil keeps no marks.
	Activity func(key string, console bool)
	// Store tells that the store is configured (SPEC §33.4: without it a
	// permission of the server opens only what keeps nothing).
	Store bool
}

// Route is one call of the web API (docs/openapi.yaml).
type Route struct {
	Method string
	// Path may hold {name} segments; a value is one path segment.
	Path string
	// App is the role a web client needs: admin or portal.
	App string
	// Session marks a call that needs a signed-in session; with a method
	// that changes state it also needs the CSRF token of the session.
	Session bool
	// MinRole is the lowest administrator role allowed ("" = any).
	MinRole string
	// Sensitive marks an action that asks for a fresh 2FA code (SPEC §21.1).
	Sensitive bool
	// Confirm marks a deletion or a mass action: it needs a 2FA check not
	// older than ConfirmWindow, and its body may carry the code (SPEC
	// §25.8).
	Confirm bool
	// Own marks a call of the own directory: it exists only in
	// server.mode = standalone and answers 404 elsewhere, whatever the
	// session (SPEC §25.8).
	Own bool
	// Step is the step of a sign-in the call belongs to (SPEC §22.2): ""
	// for a session that is signed in, StepTOTP, StepSetPassword,
	// StepConnectApp or StepNotice for one that waits for that step, "*"
	// for any session.
	Step string
	// Privacy marks a call of the personal data section: it
	// answers 404 where the section does not work (SPEC §27.1),
	// whatever the session.
	Privacy bool
	// Quiet marks a call of the script of the console that keeps the key
	// of the session fresh: it does not count as activity for
	// session_idle (SPEC §33.7).
	Quiet bool
	// Extends marks the call of the user page that extends its session
	// and gives it a new cookie; no other call of the page extends it, so
	// every extension replaces the cookie (SPEC §36.6).
	Extends bool
	// Permit marks a call of level 3: it needs the permission of the
	// server for the session (SPEC §33.3, §33.4) and the role admin.
	Permit bool
}

// Levels of the actions of the console (SPEC §33.3).
const (
	// Level1 needs the session.
	Level1 = 1
	// Level2 needs a fresh 2FA code and, where the file has one, its
	// permission (SPEC §32.11).
	Level2 = 2
	// Level3 needs the permission of the server.
	Level3 = 3
)

// Level is the level of protection of the call (SPEC §33.3); 0 for a
// call without a signed-in session.
func (r Route) Level() int {
	switch {
	case !r.Session:
		return 0
	case r.Permit:
		return Level3
	case r.Sensitive || r.Confirm:
		return Level2
	}
	return Level1
}

type handlerFunc func(s *Server, w http.ResponseWriter, r *http.Request, c *call)

type route struct {
	Route
	h handlerFunc
	// noPassword marks a call of the user page that has nothing to do
	// with own passwords: a session opened with the password of the
	// directory makes only these and, where nobody has an own password,
	// those of the personal data section; the others answer 404 (SPEC
	// §35.4, §35.5). While the page takes that password from everyone it
	// makes every call but those of ownPassword (SPEC §35.7).
	noPassword bool
	// ownPassword marks a call that only a session opened with an own
	// password makes.
	ownPassword bool
	// segs are the segments of Path.
	segs []string
}

// Shorthands of the route table.
const (
	viewer   = config.RoleViewer
	operator = config.RoleOperator
	admin    = config.RoleAdmin
)

// routeTable lists the calls. The roles and the sensitive actions are
// those of SPEC §21.1.
var routeTable = []route{
	{Route: Route{Method: "GET", Path: adminPrefix + "info", App: AppAdmin}, h: (*Server).handleAdminInfo},
	{Route: Route{Method: "POST", Path: adminPrefix + "login", App: AppAdmin}, h: (*Server).handleAdminLogin},
	{Route: Route{Method: "POST", Path: adminPrefix + "link/check", App: AppAdmin}, h: (*Server).handleLinkCheck},
	{Route: Route{Method: "POST", Path: adminPrefix + "link/password", App: AppAdmin}, h: (*Server).handleLinkPassword},
	{Route: Route{Method: "POST", Path: adminPrefix + "link/app/start", App: AppAdmin}, h: (*Server).handleLinkAppStart},
	{Route: Route{Method: "POST", Path: adminPrefix + "link/app/confirm", App: AppAdmin}, h: (*Server).handleLinkAppConfirm},
	{Route: Route{Method: "GET", Path: adminPrefix + "session", App: AppAdmin, Session: true, Step: stepAny}, h: (*Server).handleSession},
	{Route: Route{Method: "GET", Path: adminPrefix + "account", App: AppAdmin, Session: true, Step: stepAny, MinRole: viewer}, h: (*Server).handleConsoleAccount},
	{Route: Route{Method: "POST", Path: adminPrefix + "account/password", App: AppAdmin, Session: true, Step: stepAny, MinRole: viewer}, h: (*Server).handleConsolePassword},
	{Route: Route{Method: "POST", Path: adminPrefix + "account/sessions/end", App: AppAdmin, Session: true, MinRole: viewer, Sensitive: true}, h: (*Server).handleOwnSessionsEnd},
	{Route: Route{Method: "POST", Path: adminPrefix + "logout", App: AppAdmin, Session: true, Step: stepAny}, h: (*Server).handleLogout},
	{Route: Route{Method: "POST", Path: adminPrefix + "step-up", App: AppAdmin, Session: true}, h: (*Server).handleStepUp},
	{Route: Route{Method: "POST", Path: adminPrefix + "session/challenge", App: AppAdmin, Session: true, Step: stepAny, Quiet: true}, h: (*Server).handleChallenge},
	{Route: Route{Method: "POST", Path: adminPrefix + "session/proof", App: AppAdmin, Session: true, Step: stepAny, Quiet: true}, h: (*Server).handleProof},
	{Route: Route{Method: "POST", Path: adminPrefix + "requests", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleRequestCreate},
	{Route: Route{Method: "GET", Path: adminPrefix + "config", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleConfigView},
	{Route: Route{Method: "GET", Path: adminPrefix + "config/key", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleConfigKey},
	{Route: Route{Method: "GET", Path: adminPrefix + "config/changes", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleConfigChanges},
	{Route: Route{Method: "POST", Path: adminPrefix + "config/reset", App: AppAdmin, Session: true, MinRole: admin, Permit: true, Sensitive: true}, h: (*Server).handleValueReset},
	{Route: Route{Method: "GET", Path: adminPrefix + "guides", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleGuides},
	{Route: Route{Method: "POST", Path: adminPrefix + "guides/{name}/seen", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleGuideSeen},
	{Route: Route{Method: "GET", Path: adminPrefix + "draft", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleDraft},
	{Route: Route{Method: "PUT", Path: adminPrefix + "draft", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleDraftSave},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "draft", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDraftDelete},
	{Route: Route{Method: "POST", Path: adminPrefix + "draft/review", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleDraftReview},
	{Route: Route{Method: "POST", Path: adminPrefix + "draft/apply", App: AppAdmin, Session: true, MinRole: admin, Permit: true, Sensitive: true}, h: (*Server).handleDraftApply},

	{Route: Route{Method: "GET", Path: adminPrefix + "overview", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleOverview},
	{Route: Route{Method: "GET", Path: adminPrefix + "users", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleUsers},
	{Route: Route{Method: "GET", Path: adminPrefix + "users/{account}", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleUser},
	{Route: Route{Method: "GET", Path: adminPrefix + "users/{account}/log", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleUserLog},
	{Route: Route{Method: "GET", Path: adminPrefix + "log-check", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleLogSeals},
	{Route: Route{Method: "POST", Path: adminPrefix + "log-check", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleLogVerify},
	{Route: Route{Method: "POST", Path: adminPrefix + "users/{account}/block", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserBlock},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/block", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserUnblock},
	{Route: Route{Method: "POST", Path: adminPrefix + "users/{account}/link", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserLink},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/link", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserLinkRevoke},
	{Route: Route{Method: "POST", Path: adminPrefix + "users/{account}/totp-link", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserTOTPLink},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/totp-link", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserTOTPLinkRevoke},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/password", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleUserPasswordRemove},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/totp", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserTOTPReset},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/app-passwords", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserAppPasswordsRevoke},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "users/{account}/app-passwords/{profile}", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserAppPasswordRevoke},
	{Route: Route{Method: "POST", Path: adminPrefix + "users/{account}/require-change", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleUserRequireChange},
	{Route: Route{Method: "POST", Path: adminPrefix + "users/{account}/restore-access", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleRestoreAccess},
	{Route: Route{Method: "GET", Path: adminPrefix + "locks", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleLocks},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "locks/{target}/{key}", App: AppAdmin, Session: true, MinRole: operator}, h: (*Server).handleUnlock},
	{Route: Route{Method: "POST", Path: adminPrefix + "locks", App: AppAdmin, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleLock},
	{Route: Route{Method: "GET", Path: adminPrefix + "guard", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleGuard},
	{Route: Route{Method: "POST", Path: adminPrefix + "lockdown", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleLockdownSet},
	{Route: Route{Method: "GET", Path: adminPrefix + "indicators", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleIndicators},
	{Route: Route{Method: "POST", Path: adminPrefix + "baseline/learn", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleLearn},
	{Route: Route{Method: "GET", Path: adminPrefix + "blocks", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleBlocks},
	{Route: Route{Method: "GET", Path: adminPrefix + "events", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleEvents},
	// The sign-in history (SPEC §38.5): every role selects, the role
	// admin exports with a fresh code for each file.
	{Route: Route{Method: "GET", Path: adminPrefix + "sign-ins", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleSignins},
	{Route: Route{Method: "POST", Path: adminPrefix + "sign-ins/export", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleSigninExport},
	{Route: Route{Method: "GET", Path: adminPrefix + "app-names", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleAppNames},
	{Route: Route{Method: "GET", Path: adminPrefix + "apps", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleApps},
	{Route: Route{Method: "GET", Path: adminPrefix + "apps/{profile}", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleApp},
	{Route: Route{Method: "POST", Path: adminPrefix + "apps/{profile}/test", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleAppTest},
	// The recording of the client searches (SPEC §33.8): level 3, the
	// download with a fresh code as well.
	{Route: Route{Method: "GET", Path: adminPrefix + "apps/{profile}/record", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleRecording},
	{Route: Route{Method: "POST", Path: adminPrefix + "apps/{profile}/record", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleRecord},
	{Route: Route{Method: "GET", Path: adminPrefix + "apps/{profile}/record/{index}", App: AppAdmin, Session: true, MinRole: admin, Permit: true, Sensitive: true}, h: (*Server).handleRecordingFile},
	{Route: Route{Method: "POST", Path: adminPrefix + "apps/{profile}/replay", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleReplay},
	{Route: Route{Method: "GET", Path: adminPrefix + "diagnostics", App: AppAdmin, Session: true, MinRole: admin, Permit: true, Sensitive: true}, h: (*Server).handleDiagnostics},
	{Route: Route{Method: "GET", Path: adminPrefix + "logins", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleTechLogins},
	{Route: Route{Method: "PUT", Path: adminPrefix + "apps/{profile}/transition", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleTransitionSet},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "apps/{profile}/transition", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleTransitionReset},
	{Route: Route{Method: "POST", Path: adminPrefix + "apps/{profile}/sync", App: AppAdmin, Session: true, MinRole: operator}, h: (*Server).handleSyncStart},
	{Route: Route{Method: "GET", Path: adminPrefix + "console/app-form", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleAppForm},
	{Route: Route{Method: "POST", Path: adminPrefix + "apps", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAppCreate},
	{Route: Route{Method: "PUT", Path: adminPrefix + "apps/{profile}", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAppUpdate},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "apps/{profile}", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAppDelete},
	{Route: Route{Method: "PUT", Path: adminPrefix + "apps/{profile}/console", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAppEdit},
	{Route: Route{Method: "POST", Path: adminPrefix + "apps/{profile}/password", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAppPassword},
	{Route: Route{Method: "GET", Path: adminPrefix + "apps/{profile}/toml", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleAppExport},
	{Route: Route{Method: "POST", Path: adminPrefix + "console/notice/close", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleNoticeClose},
	{Route: Route{Method: "POST", Path: adminPrefix + "console/notice/reset", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleNoticeReset},
	{Route: Route{Method: "GET", Path: adminPrefix + "admins", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleAdmins},
	{Route: Route{Method: "GET", Path: adminPrefix + "admins/lost", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleLostAdmins},
	{Route: Route{Method: "POST", Path: adminPrefix + "admins/lost", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleConfirmLost},
	{Route: Route{Method: "GET", Path: adminPrefix + "held-names", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleHeldNames},
	{Route: Route{Method: "POST", Path: adminPrefix + "held-names", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDecideNames},
	{Route: Route{Method: "POST", Path: adminPrefix + "admins/{account}/link", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAdminLink},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "admins/{account}/link", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleAdminLinkRevoke},
	{Route: Route{Method: "POST", Path: adminPrefix + "reload", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleReload},
	{Route: Route{Method: "POST", Path: adminPrefix + "store/backup", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleBackupNow},
	{Route: Route{Method: "POST", Path: adminPrefix + "store/unlock", App: AppAdmin, Session: true, MinRole: admin, Permit: true}, h: (*Server).handleStoreUnlock},
	{Route: Route{Method: "GET", Path: adminPrefix + "settings", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleSettings},
	{Route: Route{Method: "PUT", Path: adminPrefix + "settings", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleSettingsPut},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/notice", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleNoticeAdmin},
	{Route: Route{Method: "PUT", Path: adminPrefix + "privacy/notice", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleNoticeDraft},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/notice/publish", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handlePublish},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/notice/current", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleNoticeCurrent},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/notice/file", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleNoticeFile},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/notice/unread", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleNoticeUnread},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/notice/unread", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleNoticeUnreadExport},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/acknowledgements", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleAcks},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/requests", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleRequests},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/requests", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleRequestRegister},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/requests/{id}", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleRequest},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/requests/{id}/close", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleRequestClose},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/requests/{id}/copy", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleCopyForm},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/requests/{id}/copy/file", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleCopyFile},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/planned", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handlePlanned},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/planned/{id}/postpone", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handlePostpone},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/planned/held/confirm", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleHeldConfirm},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/breaches", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleBreaches},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/breaches", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleBreachCreate},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/breaches/{id}", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleBreach},
	{Route: Route{Method: "PATCH", Path: adminPrefix + "privacy/breaches/{id}", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleBreachUpdate},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/breaches/{id}/close", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleBreachClose},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/register", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleRegister},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/compliance", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleCompliance},
	{Route: Route{Method: "GET", Path: adminPrefix + "privacy/recipients", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleRecipients},
	{Route: Route{Method: "POST", Path: adminPrefix + "privacy/compliance/backup", App: AppAdmin, Privacy: true, Session: true, MinRole: admin}, h: (*Server).handleBackupMark},
	{Route: Route{Method: "GET", Path: adminPrefix + "approvals", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleApprovals},
	{Route: Route{Method: "POST", Path: adminPrefix + "approvals/{id}/cancel", App: AppAdmin, Session: true, MinRole: operator}, h: (*Server).handleApprovalCancel},
	{Route: Route{Method: "POST", Path: adminPrefix + "upstreams/check", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleUpstreamCheck},
	{Route: Route{Method: "GET", Path: adminPrefix + "breached", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleBreached},
	{Route: Route{Method: "POST", Path: adminPrefix + "breached/update", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleBreachedUpdate},
	{Route: Route{Method: "GET", Path: adminPrefix + "passwords/expiry", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handlePasswordExpiry},
	{Route: Route{Method: "GET", Path: adminPrefix + "inactivity", App: AppAdmin, Session: true, MinRole: viewer}, h: (*Server).handleInactivity},
	{Route: Route{Method: "GET", Path: adminPrefix + "sync/{profile}/held", App: AppAdmin, Session: true, MinRole: admin}, h: (*Server).handleHeld},
	{Route: Route{Method: "POST", Path: adminPrefix + "sync/{profile}/held", App: AppAdmin, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleHeldDecide},

	{Route: Route{Method: "GET", Path: adminPrefix + "dir/info", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirInfo},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/ous", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirOUs},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/ous", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirOUCreate},
	{Route: Route{Method: "PATCH", Path: adminPrefix + "dir/ous/{id}", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirOUUpdate},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/ous/{id}/delete", App: AppAdmin, Own: true, Session: true, MinRole: admin, Confirm: true}, h: (*Server).handleDirOUDelete},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/entries", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirEntries},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/users", App: AppAdmin, Own: true, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleDirUserCreate},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/users/{id}", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirUser},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/users/{id}/changes", App: AppAdmin, Own: true, Session: true, MinRole: admin}, h: (*Server).handleDirUserChanges},
	{Route: Route{Method: "PATCH", Path: adminPrefix + "dir/users/{id}", App: AppAdmin, Own: true, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleDirUserUpdate},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/users/{id}/delete", App: AppAdmin, Own: true, Session: true, MinRole: admin, Confirm: true}, h: (*Server).handleDirUserDelete},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/users/{id}/restore", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirUserRestore},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/users/{id}/groups", App: AppAdmin, Own: true, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleDirUserGroups},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/bulk/check", App: AppAdmin, Own: true, Session: true, MinRole: operator}, h: (*Server).handleDirBulkCheck},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/bulk", App: AppAdmin, Own: true, Session: true, MinRole: operator, Confirm: true}, h: (*Server).handleDirBulk},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/import", App: AppAdmin, Own: true, Session: true, MinRole: admin}, h: (*Server).handleDirImportInfo},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/import/check", App: AppAdmin, Own: true, Session: true, MinRole: admin}, h: (*Server).handleDirImportCheck},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/import/check/{id}", App: AppAdmin, Own: true, Session: true, MinRole: admin}, h: (*Server).handleDirImportKept},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/import", App: AppAdmin, Own: true, Session: true, MinRole: admin, Confirm: true}, h: (*Server).handleDirImport},
	{Route: Route{Method: "PUT", Path: adminPrefix + "dir/import/capture", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleCaptureSet},
	{Route: Route{Method: "DELETE", Path: adminPrefix + "dir/import/capture", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleCaptureReset},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/groups", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirGroups},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/groups", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirGroupCreate},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/groups/{id}", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirGroup},
	{Route: Route{Method: "PATCH", Path: adminPrefix + "dir/groups/{id}", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirGroupUpdate},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/groups/{id}/members", App: AppAdmin, Own: true, Session: true, MinRole: operator, Sensitive: true}, h: (*Server).handleDirGroupMembers},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/groups/{id}/delete", App: AppAdmin, Own: true, Session: true, MinRole: admin, Confirm: true}, h: (*Server).handleDirGroupDelete},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/groups/{id}/restore", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirGroupRestore},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/fields", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirFields},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/fields", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirFieldCreate},
	{Route: Route{Method: "GET", Path: adminPrefix + "dir/fields/{name}", App: AppAdmin, Own: true, Session: true, MinRole: viewer}, h: (*Server).handleDirField},
	{Route: Route{Method: "PATCH", Path: adminPrefix + "dir/fields/{name}", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirFieldUpdate},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/fields/{name}/delete", App: AppAdmin, Own: true, Session: true, MinRole: admin, Confirm: true}, h: (*Server).handleDirFieldDelete},
	{Route: Route{Method: "POST", Path: adminPrefix + "dir/fields/{name}/restore", App: AppAdmin, Own: true, Session: true, MinRole: admin, Sensitive: true}, h: (*Server).handleDirFieldRestore},

	{Route: Route{Method: "GET", Path: portalPrefix + "info", App: AppPortal}, h: (*Server).handlePortalInfo},
	{Route: Route{Method: "POST", Path: portalPrefix + "login", App: AppPortal}, h: (*Server).handlePortalLogin},
	{Route: Route{Method: "POST", Path: portalPrefix + "login/code", App: AppPortal, Session: true, Step: StepTOTP}, h: (*Server).handlePortalCode},
	{Route: Route{Method: "POST", Path: portalPrefix + "login/totp/start", App: AppPortal, Session: true, Step: StepConnectApp}, h: (*Server).handleEnrolStart},
	{Route: Route{Method: "POST", Path: portalPrefix + "login/totp/confirm", App: AppPortal, Session: true, Step: StepConnectApp}, h: (*Server).handleEnrolConfirm},
	{Route: Route{Method: "GET", Path: portalPrefix + "session", App: AppPortal, Session: true, Step: stepAny, Extends: true}, h: (*Server).handlePortalSession, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "session/challenge", App: AppPortal, Session: true}, h: (*Server).handlePortalChallenge, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "logout", App: AppPortal, Session: true, Step: stepAny}, h: (*Server).handleLogout, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "link/check", App: AppPortal}, h: (*Server).handlePortalLinkCheck},
	{Route: Route{Method: "POST", Path: portalPrefix + "link/notice", App: AppPortal, Privacy: true}, h: (*Server).handleLinkNotice},
	{Route: Route{Method: "POST", Path: portalPrefix + "link/notice/text", App: AppPortal, Privacy: true}, h: (*Server).handleLinkNoticeText},
	{Route: Route{Method: "POST", Path: portalPrefix + "link/password", App: AppPortal}, h: (*Server).handlePortalLinkPassword},
	{Route: Route{Method: "POST", Path: portalPrefix + "totp-link/check", App: AppPortal}, h: (*Server).handleTOTPLinkCheck},
	{Route: Route{Method: "POST", Path: portalPrefix + "totp-link/start", App: AppPortal}, h: (*Server).handleTOTPLinkStart},
	{Route: Route{Method: "POST", Path: portalPrefix + "totp-link/confirm", App: AppPortal}, h: (*Server).handleTOTPLinkConfirm},
	{Route: Route{Method: "GET", Path: portalPrefix + "notice", App: AppPortal, Privacy: true, Session: true, Step: stepAny}, h: (*Server).handleNotice, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "notice", App: AppPortal, Privacy: true, Session: true, Step: StepNotice}, h: (*Server).handleNoticeAck, noPassword: true},
	{Route: Route{Method: "GET", Path: portalPrefix + "account", App: AppPortal, Session: true}, h: (*Server).handlePortalAccount, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "sessions/end", App: AppPortal, Session: true}, h: (*Server).handlePortalSessionsEnd, noPassword: true},
	{Route: Route{Method: "GET", Path: portalPrefix + "approvals", App: AppPortal, Session: true}, h: (*Server).handlePortalApprovals, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "approvals/answer", App: AppPortal, Session: true}, h: (*Server).handlePortalAnswer, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "approvals/window", App: AppPortal, Session: true}, h: (*Server).handlePortalWindow, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "systems/code", App: AppPortal, Session: true}, h: (*Server).handlePortalSystemCode, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "systems/disconnect", App: AppPortal, Session: true}, h: (*Server).handlePortalSystemDisconnect, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "approvals/not-me", App: AppPortal, Session: true}, h: (*Server).handlePortalDisown, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "requests", App: AppPortal, Privacy: true, Session: true}, h: (*Server).handlePortalRequestNew},
	{Route: Route{Method: "GET", Path: portalPrefix + "requests/{id}", App: AppPortal, Privacy: true, Session: true}, h: (*Server).handlePortalRequest},
	{Route: Route{Method: "POST", Path: portalPrefix + "requests/{id}/copy", App: AppPortal, Privacy: true, Session: true}, h: (*Server).handlePortalCopy},
	{Route: Route{Method: "POST", Path: portalPrefix + "password/set", App: AppPortal, Session: true, Step: StepSetPassword}, h: (*Server).handlePortalSetPassword},
	{Route: Route{Method: "POST", Path: portalPrefix + "password/change", App: AppPortal, Session: true}, h: (*Server).handlePortalChangePassword},
	{Route: Route{Method: "POST", Path: portalPrefix + "totp/start", App: AppPortal, Session: true}, h: (*Server).handlePortalTOTPStart, ownPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "totp/confirm", App: AppPortal, Session: true}, h: (*Server).handlePortalTOTPConfirm, ownPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "totp/merged", App: AppPortal, Session: true}, h: (*Server).handlePortalTOTPMerged, noPassword: true},
	{Route: Route{Method: "POST", Path: portalPrefix + "app-passwords/generate", App: AppPortal, Session: true}, h: (*Server).handlePortalAppGenerate},
	{Route: Route{Method: "POST", Path: portalPrefix + "app-passwords/set", App: AppPortal, Session: true}, h: (*Server).handlePortalAppSet},
	{Route: Route{Method: "POST", Path: portalPrefix + "app-passwords/revoke", App: AppPortal, Session: true}, h: (*Server).handlePortalAppRevoke},
	{Route: Route{Method: "POST", Path: portalPrefix + "restore-access", App: AppPortal, Session: true}, h: (*Server).handlePortalRestore},
	{Route: Route{Method: "POST", Path: portalPrefix + "keys", App: AppPortal, Own: true, Session: true}, h: (*Server).handlePortalKeyAdd},
	{Route: Route{Method: "POST", Path: portalPrefix + "keys/remove", App: AppPortal, Own: true, Session: true}, h: (*Server).handlePortalKeyRemove},
	{Route: Route{Method: "POST", Path: portalPrefix + "details", App: AppPortal, Own: true, Session: true}, h: (*Server).handlePortalDetails},
}

func init() {
	for i := range routeTable {
		routeTable[i].segs = strings.Split(routeTable[i].Path, "/")
	}
}

// Routes lists every call with the role and the session rules it needs.
func Routes() []Route {
	out := make([]Route, len(routeTable))
	for i, r := range routeTable {
		out[i] = r.Route
	}
	return out
}

// emergency is the emergency administrator of [web.admin] (SPEC §19.2).
type emergency struct {
	display string
	userSum [sha256.Size]byte
	hash    *profile.PasswordHash
	secret  []byte
	// print changes when the name, the hash or the secret changes.
	print [sha256.Size]byte
}

// owns reports whether name, normalized, is the name of the emergency
// administrator.
func (e *emergency) owns(name string) bool {
	sum := sha256.Sum256([]byte(name))
	return e != nil && subtle.ConstantTimeCompare(sum[:], e.userSum[:]) == 1
}

// state is the configuration-dependent part; Configure swaps it.
type state struct {
	clients []client
	lim     limits
	// idle and full are the lifetimes of the panel sessions, portalIdle
	// and portalFull those of the user page.
	idle       time.Duration
	full       time.Duration
	portalIdle time.Duration
	portalFull time.Duration
	stepUp     time.Duration
	// tolerance is [totp] tolerance, for the emergency administrator.
	tolerance int
	// proof is session_proof: a console session without a signature of
	// its key for longer ends (SPEC §33.7).
	proof time.Duration
	// permitMax is permit_max: the longest permission of the server
	// (SPEC §33.4).
	permitMax time.Duration
	emergency *emergency
}

// Server serves the web API.
type Server struct {
	o      Options
	log    *slog.Logger
	state  atomic.Pointer[state]
	routes []route

	sessions *sessions
	counters *counters
	// denials counts the calls without the right client token.
	denials *api.Denials
	// networks are the addresses people signed in to the user page from.
	networks *networks
	// proxies are the web containers that name a proxy as the browser.
	proxies proxyAddrs
	egress  egressStates
	// imports keeps the checks of the Import page.
	imports imports

	// slots bounds the password checks in progress; floor has their
	// durations: the usual one is the least time a failed sign-in takes. The
	// checks so far say little of those the directory makes, and nothing
	// right after the start: AdminDirectoryTime and PortalDirectoryTime tell
	// them.
	slots chan struct{}
	floor checkTimes
	// dirFloor is the same for the checks of directory accounts, userFloor
	// for the sign-ins of the user page, both from the start of the request.
	dirFloor  checkTimes
	userFloor checkTimes

	// emu guards the last accepted 2FA step of the emergency administrator.
	emu      sync.Mutex
	lastStep uint64

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	servers []*http.Server
	sweeper bool
	wg      sync.WaitGroup
}

// New creates a server without clients; Configure installs them.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	if o.Mode == "" {
		o.Mode = "proxy"
	}
	s := &Server{o: o, log: o.Logger, routes: routeTable, slots: make(chan struct{}, hashSlots), denials: api.NewDenials(o.Events, o.Logger, o.Now)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.state.Store(&state{idle: config.WebMinSessionIdle, full: config.WebMinSessionIdle, stepUp: config.WebMinStepUpAfter,
		proof: config.WebMinSessionProof, portalIdle: config.WebMinSessionIdle, portalFull: config.WebMinSessionIdle})
	s.sessions = newSessions(o.Rand, func(app string) (time.Duration, time.Duration) {
		st := s.state.Load()
		if app == AppPortal {
			return st.portalIdle, st.portalFull
		}
		return st.idle, st.full
	}, func() time.Duration { return s.state.Load().proof })
	s.counters = newCounters(store.BucketWebCounters, o.Counters, o.Logger)
	s.networks = newNetworks()
	return s
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// Configure installs the web clients, the session lifetimes of both
// applications, the emergency administrator of [web], the tolerance of its
// 2FA code and the sign-in limits, which are the values of [ratelimit]
// counted apart from the LDAP limits. The previous
// state stays on error. Sessions of the emergency administrator end when
// its name, hash or secret changes.
func (s *Server) Configure(w config.Web, rl config.Ratelimit, codes config.TOTP, res SecretResolver) error {
	set, err := Prepare(w, rl, codes, res)
	if err != nil {
		return err
	}
	s.Apply(set)
	return nil
}

// AuthSettings are the checked settings of [web], ready for Apply.
type AuthSettings struct{ state *state }

// Prepare reads and checks what Configure installs and puts nothing in
// force: a configuration with a value that cannot be used is refused before
// it serves (SPEC §3.6). The error names the key, never a value.
func Prepare(w config.Web, rl config.Ratelimit, codes config.TOTP, res SecretResolver) (*AuthSettings, error) {
	st := &state{
		tolerance: codes.Tolerance,
		idle:      w.Admin.SessionIdle.D(), full: w.Admin.SessionMax.D(), stepUp: w.Admin.StepUpAfter.D(), proof: w.Admin.SessionProof.D(), permitMax: w.Admin.PermitMax.D(),
		portalIdle: w.Portal.SessionIdle.D(), portalFull: w.Portal.SessionMax.D(),
		lim: limits{
			ip:      limit{max: rl.IP.WebMaxFailures, window: rl.IP.Window.D(), lock: rl.IP.LockDuration.D()},
			account: limit{max: rl.Account.MaxFailures, window: rl.Account.Window.D(), lock: rl.Account.LockDuration.D()},
		},
	}
	for i := range w.Clients {
		cc := &w.Clients[i]
		v, _, err := res.Resolve(cc.TokenSource())
		if err != nil {
			return nil, fmt.Errorf("web.client[%d].token: %w", i, err)
		}
		tok := strings.TrimSpace(v.Reveal())
		v.Wipe()
		if len(tok) < MinTokenBytes {
			return nil, fmt.Errorf("web.client[%d].token: must be at least %d bytes", i, MinTokenBytes)
		}
		c := client{name: cc.Name, role: cc.Role, sum: sha256.Sum256([]byte(tok))}
		for j := range st.clients {
			if subtle.ConstantTimeCompare(st.clients[j].sum[:], c.sum[:]) == 1 {
				return nil, fmt.Errorf("web.client[%d].token: same value as web.client[%d] (%q); every token must be distinct", i, j, st.clients[j].name)
			}
		}
		for _, cidr := range cc.AllowCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, fmt.Errorf("web.client[%d].allow_cidrs: %w", i, err)
			}
			c.nets = append(c.nets, p.Masked())
		}
		st.clients = append(st.clients, c)
	}
	if w.Admin.EmergencySet() {
		em, err := loadEmergency(&w.Admin, res)
		if err != nil {
			return nil, err
		}
		st.emergency = em
	}
	return &AuthSettings{state: st}, nil
}

// Apply puts the settings in force. Sessions of the emergency administrator
// end when its name, hash or secret changed.
func (s *Server) Apply(set *AuthSettings) {
	st := set.state
	old := s.state.Swap(st)
	if old != nil && old.emergency != nil && (st.emergency == nil || st.emergency.print != old.emergency.print) {
		s.emu.Lock()
		s.lastStep = 0
		s.emu.Unlock()
		if n := s.sessions.endEmergency(); n > 0 {
			s.log.Info("emergency administrator changed, its sessions ended", "sessions", n)
		}
	}
	if st.emergency != nil && s.floor.usual() == 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// A probe: it measures one check, so the first refusals are padded too.
			if _, err := s.verifyPassword(s.ctx, st.emergency.hash, nil); err != nil {
				s.log.Debug("web sign-in probe skipped", "err", err)
			}
		}()
	}
}

// loadEmergency resolves and checks the three values of the emergency
// administrator. Errors name the key, never a value.
func loadEmergency(a *config.WebAdmin, res SecretResolver) (*emergency, error) {
	hv, _, err := res.Resolve(a.EmergencyHashSource())
	if err != nil {
		return nil, fmt.Errorf("web.admin.emergency_password_hash: %w", err)
	}
	phc := strings.TrimSpace(hv.Reveal())
	hv.Wipe()
	if err := config.ValidateArgon2PHC(phc); err != nil {
		return nil, fmt.Errorf("web.admin.emergency_password_hash: %w", err)
	}
	hash, err := profile.ParsePasswordHash(phc)
	if err != nil {
		return nil, errors.New("web.admin.emergency_password_hash: not an argon2id PHC string")
	}
	sv, _, err := res.Resolve(a.EmergencyTOTPSource())
	if err != nil {
		return nil, fmt.Errorf("web.admin.emergency_totp_secret: %w", err)
	}
	sec, err := totp.DecodeSecret(sv.Reveal())
	sv.Wipe()
	if err != nil {
		return nil, errors.New("web.admin.emergency_totp_secret: must be base32 of at least 160 bits")
	}
	name := normalizeName(a.EmergencyUser)
	var all []byte
	for _, part := range [][]byte{[]byte(name), []byte(phc), sec} {
		all = append(fmt.Appendf(all, "%d:", len(part)), part...)
	}
	return &emergency{display: a.EmergencyUser, userSum: sha256.Sum256([]byte(name)), hash: hash, secret: sec, print: sha256.Sum256(all)}, nil
}

// EmergencyTOTPSecret returns the text form of the 2FA secret of the
// emergency administrator, for aldapctl admin totp-show (SPEC §19.2).
func (s *Server) EmergencyTOTPSecret() (user, secretText string, ok bool) {
	em := s.state.Load().emergency
	if em == nil {
		return "", "", false
	}
	return em.display, totp.EncodeSecret(em.secret), true
}

// EndSessions ends every session of an account in an application: after a
// password change, a block or the loss of a role.
func (s *Server) EndSessions(app, key string) int {
	return s.sessions.endWhere(func(x *session) bool { return x.app == app && x.key == key })
}

// Handler returns the handler of the web listener.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				// The value of a panic may carry request data: only its type is logged.
				s.log.Error("web api handler failed", "path", r.URL.Path, "panic", fmt.Sprintf("%T", p))
				writeError(w, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		s.serve(w, r)
	})
}

// call is the authenticated context of one request.
type call struct {
	client string
	app    string
	// ip and agent describe the person's browser as the web container
	// reports them; addr is ip parsed.
	ip    string
	addr  netip.Addr
	agent useragent.Name
	// proxied marks an address that belongs to a reverse proxy: everybody
	// behind it has it, so it opens nothing (person).
	proxied bool
	// sess is a copy of the session; sid is the key of its cookie in
	// force. grace marks a call with a replaced cookie inside its 30
	// seconds (SPEC §33.7).
	sess  *session
	sid   [sha256.Size]byte
	grace bool
	st    *state
	// params are the {name} values of the path.
	params map[string]string
}

// serve decides a request: the web client by token and source, its role
// against the application of the path, then the route, the session, the
// CSRF token, the step of the session, the administrator role and the age
// of the 2FA check.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	st := s.state.Load()
	source := remoteIP(r)
	cl := matchClient(st.clients, bearer(r))
	if cl == nil {
		s.refusedClient(r, "", source, api.DeniedUnauthorized)
		w.Header().Set("WWW-Authenticate", `Bearer realm="aldap-web"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "a valid web client token is required")
		return
	}
	if !cl.allowedFrom(source) {
		s.refusedClient(r, cl.name, source, api.DeniedSource)
		writeError(w, http.StatusForbidden, "forbidden_source", "the token is not allowed from this address")
		return
	}
	app := appOf(r.URL.Path)
	if app == "" {
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return
	}
	if cl.role != app {
		s.refusedClient(r, cl.name, source, api.DeniedWebRole)
		writeError(w, http.StatusForbidden, "wrong_role", "the token does not open the calls of this application")
		return
	}
	rt, params, allow := s.lookup(r.Method, r.URL.EscapedPath())
	if rt == nil {
		if len(allow) > 0 {
			w.Header().Set("Allow", strings.Join(allow, ", "))
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method "+r.Method+" is not allowed")
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return
	}
	c := &call{client: cl.name, app: app, st: st, params: params, agent: agentOf(r)}
	addr, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(HeaderClientAddr)))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", HeaderClientAddr+" must be the address of the person's browser")
		return
	}
	c.addr = addr.Unmap()
	c.ip = c.addr.String()
	c.proxied = r.Header.Get(HeaderClientProxy) != ""
	s.egress.note(cl.name, r.Header.Get(HeaderEgress))
	if r.Method == http.MethodPost {
		// Forms only: the check of a proxy itself opens pages.
		s.proxies.note(cl.name, app, c.addr, c.proxied, s.o.Now())
	}
	if rt.Session && !s.authorize(w, r, c, rt) {
		return
	}
	ctx := vault.WebCall(r.Context())
	if c.sess != nil && c.sess.kind != KindUser {
		// The log of actions with personal data names the administrator
		// and the role (SPEC §27.6).
		ctx = privacy.WithActor(ctx, privacy.Actor{By: c.sess.account, Role: c.sess.role})
	}
	// Password hashing for a page keeps to the web share of the queue, so
	// the binds of applications always have room (vault.WebCall).
	if app == AppAdmin {
		s.answer(w, r.WithContext(ctx), c, rt)
		return
	}
	rt.h(s, w, r.WithContext(ctx), c)
}

// authorize checks the session rules of a route; it writes the refusal.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, c *call, rt *route) bool {
	now := s.o.Now()
	f := s.sessions.get(c.app, r.Header.Get(HeaderSession), c.ip, now, rt.Quiet || c.app == AppPortal && !rt.Extends)
	if f.ended != "" {
		// A replaced cookie came back after its 30 seconds.
		s.reportEnded(c, &f.sess, f.ended)
	}
	if !f.ok {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return false
	}
	sess := f.sess
	c.sess, c.sid, c.grace = &sess, f.sid, f.grace
	if !s.checkGuard(w, c, now) {
		return false
	}
	if (sess.kind == KindDirectory && !s.stillAdmin(c)) || (sess.kind == KindUser && !s.stillUser(c)) {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !sess.csrfOK(r.Header.Get(HeaderCSRF)) {
		writeError(w, http.StatusForbidden, "csrf_failed", "the request does not carry the token of the session")
		return false
	}
	if !s.routeAllows(w, c, rt, &sess, now) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && sess.step == "" {
		s.touch(&sess, false)
	}
	return true
}

// routeAllows checks the step, the role, the permission of the server and
// the fresh 2FA code a route needs; it writes the refusal.
func (s *Server) routeAllows(w http.ResponseWriter, c *call, rt *route, sess *session, now time.Time) bool {
	switch {
	case sess.dirPassword && !s.dirPasswordAllows(rt, sess):
		writeError(w, http.StatusNotFound, "not_found", "no such call")
	case rt.Step != stepAny && rt.Step != sess.step:
		writeError(w, http.StatusForbidden, "wrong_step", "the session does not open this call")
	case rt.MinRole != "" && roleRank[sess.role] < roleRank[rt.MinRole]:
		s.denied(c, rt.Method+" "+strings.TrimPrefix(rt.Path, adminPrefix), "")
		writeError(w, http.StatusForbidden, "forbidden", "the role does not allow this action")
	case rt.Permit && !sess.permitted(now):
		// Nothing of what the call would show or change leaves the core.
		writeError(w, http.StatusForbidden, "permit_required", "a permission of the server is required")
	case rt.Sensitive && now.Sub(sess.verified) > c.st.stepUp:
		writeError(w, http.StatusForbidden, "step_up_required", "a fresh 2FA code is required")
	default:
		return true
	}
	return false
}

// dirPasswordAllows reports whether a session the password of the
// directory opened makes the call.
func (s *Server) dirPasswordAllows(rt *route, sess *session) bool {
	return rt.noPassword || rt.Privacy && s.personalData(sess) || !rt.ownPassword && s.wholePage(sess)
}

// touch marks an action of a person from the directory; the emergency
// administrator has no account to mark.
func (s *Server) touch(sess *session, console bool) {
	if s.o.Activity != nil && (sess.kind == KindDirectory || sess.kind == KindUser) && sess.key != "" {
		s.o.Activity(sess.key, console)
	}
}

// stillAdmin checks an administrator from the directory on every call:
// the session ends once the account leaves the role groups, loses its
// access or is blocked here, and it follows a change of the role.
func (s *Server) stillAdmin(c *call) bool {
	role := ""
	if s.o.Directory != nil {
		role = s.o.Directory.AdminRole(c.sess.key)
	}
	if roleRank[role] == 0 {
		if n := s.EndSessions(c.app, c.sess.key); n > 0 {
			s.log.Info("administrator lost the role, its sessions ended", "account", c.sess.account, "sessions", n)
		}
		return false
	}
	if role != c.sess.role {
		s.sessions.setRole(c.sid, role)
		c.sess.role = role
	}
	return true
}

// maxParamLen bounds one {name} value of a path.
const maxParamLen = 512

// lookup finds the route of a method and an escaped path with the values
// of its {name} segments; allow lists the methods of the path when only
// the method differs.
func (s *Server) lookup(method, escaped string) (*route, map[string]string, []string) {
	segs := strings.Split(escaped, "/")
	var allow []string
	for i := range s.routes {
		rt := &s.routes[i]
		params, ok := matchSegments(rt.segs, segs)
		if !ok || (rt.Own && s.o.Own == nil) || (rt.Privacy && s.section() == nil) {
			continue
		}
		if rt.Method == method {
			return rt, params, nil
		}
		allow = append(allow, rt.Method)
	}
	return nil, nil, allow
}

// matchSegments compares the segments of a route with those of a request.
func matchSegments(pattern, segs []string) (map[string]string, bool) {
	if len(pattern) != len(segs) {
		return nil, false
	}
	var params map[string]string
	for i, p := range pattern {
		if len(p) < 2 || p[0] != '{' || p[len(p)-1] != '}' {
			if p != segs[i] {
				return nil, false
			}
			continue
		}
		v, err := url.PathUnescape(segs[i])
		if err != nil || v == "" || len(v) > maxParamLen {
			return nil, false
		}
		if params == nil {
			params = map[string]string{}
		}
		params[p[1:len(p)-1]] = v
	}
	return params, true
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// cleanName is an account name as it goes into an event: printable and
// bounded, whatever the form sent.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > maxNameLen {
		s = strings.ToValidUTF8(s[:maxNameLen], "")
	}
	return s
}

// apiError is the error body of every call, the same as in the API (SPEC §7).
type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, v any) { writeJSONStatus(w, http.StatusOK, v) }

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "response encoding failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n')) //nolint:errcheck // the client may be gone
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	b, _ := json.Marshal(apiError{Error: msg, Code: code}) //nolint:errcheck // two strings always encode
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n')) //nolint:errcheck // the client may be gone
}

// decode reads a JSON body of bounded size into v; it writes the refusal.
// Unknown fields are refused. The error text never repeats the body.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "the body must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "the body is not the expected JSON object")
		return false
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "bad_request", "the body holds more than one JSON value")
		return false
	}
	return true
}

// Serve serves the web API on ln over TLS. A listener without TLS is
// refused and closed.
func (s *Server) Serve(ln net.Listener, tlsCfg *tls.Config) error {
	if tlsCfg == nil {
		_ = ln.Close() //nolint:errcheck // refused listener
		return ErrTLSRequired
	}
	tl := tls.NewListener(ln, tlsCfg)
	hs := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	s.mu.Lock()
	s.servers = append(s.servers, hs)
	startSweeper := !s.sweeper
	s.sweeper = true
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := hs.Serve(tl); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("web api listener stopped", "addr", ln.Addr().String(), "err", err)
		}
	}()
	if startSweeper {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.sweepLoop()
		}()
	}
	s.log.Info("web api listening", "addr", ln.Addr().String())
	return nil
}

func (s *Server) sweepLoop() {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.Sweep()
		}
	}
}

// Sweep drops expired sessions and counters.
func (s *Server) Sweep() {
	now := s.o.Now()
	s.sessions.sweep(now)
	s.emitRequests(s.sessions.expireRequests(now))
	s.counters.sweep(s.state.Load().lim, now)
	s.networks.sweep(now)
	s.imports.sweep(now)
}

// Shutdown stops every listener within ctx; the sessions end with the
// process (SPEC §20.2).
func (s *Server) Shutdown(ctx context.Context) {
	s.cancel()
	s.mu.Lock()
	servers := s.servers
	s.servers = nil
	s.mu.Unlock()
	for _, hs := range servers {
		if err := hs.Shutdown(ctx); err != nil {
			_ = hs.Close() //nolint:errcheck // forced close after the timeout
		}
	}
	s.wg.Wait()
	s.denials.Flush()
}
