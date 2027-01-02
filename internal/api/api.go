package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ids"
	"aldap/internal/metrics"
	"aldap/internal/privacy"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
)

// Scopes of [[api.token]] (SPEC §3.4). admin implies every other scope.
const (
	ScopeEventsRead = "events:read"
	ScopeLocksRead  = "locks:read"
	ScopeLocksWrite = "locks:write"
	ScopeStatusRead = "status:read"
	ScopeAdmin      = "admin"
	// ScopePasswordsRead reads the age of passwords for an external
	// notification system (SPEC §31.9).
	ScopePasswordsRead = "passwords:read"
	// ScopePublic marks routes served without a token.
	ScopePublic = ""
	// ScopeMetrics is status:read, or public with [api.metrics].public.
	ScopeMetrics = "metrics"
	// ScopeIPC marks routes served on the IPC socket only: no token opens
	// them over TCP.
	ScopeIPC = "ipc"
)

// Sentinel errors a Backend wraps; they select the HTTP status.
var (
	ErrNotFound       = errors.New("not found")
	ErrInvalidConfig  = errors.New("configuration invalid")
	ErrNoConfigFile   = errors.New("the configuration does not come from a file")
	ErrNotReplica     = errors.New("profile is not a replica (cache.mode)")
	ErrNotImplemented = errors.New("not implemented")
	// ErrNoRecordFile refuses recording for a profile without record.file.
	ErrNoRecordFile = errors.New("record.file is not set for the profile")
	// ErrConfigReadOnly refuses PUT /v1/config when the configuration file
	// cannot be written (read-only mount, e.g. a container volume with :ro).
	ErrConfigReadOnly = errors.New("the configuration file is read-only")
	// ErrInsecureListen refuses a non-loopback listener without TLS.
	ErrInsecureListen = errors.New("TLS is mandatory when the API listens beyond loopback")
)

// Backend is what the daemon provides for the configuration-dependent
// endpoints. It follows the current configuration across reloads.
type Backend interface {
	Profiles() []ProfileInfo
	Upstreams() map[string][]upstream.ServerStatus
	// Ready reports whether every proxy profile has an upstream server up;
	// in server.mode = standalone, whether the store is unlocked.
	Ready() bool
	Test(ctx context.Context, profile string, req vdir.TestRequest) (vdir.TestResult, error)
	// ConfigTOML renders the running configuration with secrets masked.
	ConfigTOML() ([]byte, error)
	// ApplyConfig validates body, writes it atomically with a backup of the
	// previous file and reloads; on a failed reload the previous file is restored.
	ApplyConfig(ctx context.Context, body []byte) (ApplyResult, error)
	// ValidateConfig checks body like ApplyConfig without writing or
	// reloading (PUT /v1/config?dry_run=true).
	ValidateConfig(ctx context.Context, body []byte) error
	Reload(ctx context.Context) error
	Sync(ctx context.Context, profile string) error
	// Record starts or stops request recording of a profile.
	Record(ctx context.Context, profile string, on bool) error
	// Replicas reports the copy of every replica profile (/v1/status).
	Replicas() []ReplicaStatus
	// Alerts lists the alerts that hold now (SPEC §42.2).
	Alerts() []Alert
	// WebContainers lists what of the outgoing connections of each web
	// container is limited (SPEC §43.5).
	WebContainers() []WebContainer
	// Held returns the snapshot of a profile held by the sync guard
	// (ErrNotHeld when none).
	Held(profile string) (HeldSnapshot, error)
	// DecideHeld approves or rejects it; a non-empty id must name the
	// snapshot held now (ErrHeldChanged otherwise). by names the caller.
	DecideHeld(profile string, approve bool, id, by string) (HeldSnapshot, error)
}

// UpstreamChecker checks the servers of a directory again at once, also
// after the directory refused the service account (SPEC §32.4, «Check
// now»). The backend of the daemon implements it.
type UpstreamChecker interface {
	// CheckUpstream lets the service account of the upstream bind again
	// and checks every server; ErrNotFound for an unknown name.
	CheckUpstream(name string) error
}

// ProfileInfo describes a profile without secrets (/v1/profiles).
type ProfileInfo struct {
	Name        string       `json:"name"`
	Mode        string       `json:"mode"`
	Transport   string       `json:"transport"`
	Listen      []string     `json:"listen"`
	Upstream    string       `json:"upstream,omitempty"`
	VirtualBase string       `json:"virtual_base"`
	Bases       []string     `json:"bases"`
	Sources     []SourceInfo `json:"sources,omitempty"`
	Cache       string       `json:"cache"`
	// Title is the name of the application for people (SPEC §32.9).
	Title string `json:"title,omitempty"`
}

// SourceInfo is one profile.<name>.sources entry: its subtree and whether
// it has a filter of its own (the filter text is in GET /v1/config only,
// like the profile filter).
type SourceInfo struct {
	Base     string `json:"base"`
	Filtered bool   `json:"filtered"`
}

// ApplyResult is the answer of PUT /v1/config.
type ApplyResult struct {
	OK     bool   `json:"ok"`
	DryRun bool   `json:"dry_run,omitempty"`
	Backup string `json:"backup,omitempty"`
	// Overridden names the keys whose value in the file changed while the
	// admin panel decides them: the new value does not apply (SPEC §32.11).
	Overridden []string `json:"overridden,omitempty"`
}

// LockGuard tells who may lock an account by hand (SPEC §43.11).
type LockGuard interface {
	// LockAllowed refuses a role below admin (ErrAdminOnly) for an account
	// with a role in the console; key is the account as the sign-ins count
	// it.
	LockAllowed(key, role string) error
}

// Options wire a Server to the process-wide models.
type Options struct {
	Backend Backend
	Bus     *events.Bus
	Limiter *ratelimit.Limiter
	// LockGuard refuses a lock by hand of an account with a role in the
	// console; nil: no account has one.
	LockGuard LockGuard
	IDs       *ids.Engine
	// Metrics serves /metrics (nil = 404).
	Metrics *metrics.Metrics
	// Vault serves the store and the ALDAP blocks (nil = no [store]).
	Vault Vault
	// Logs checks the logs and tells of their seals (nil = 404 no_store).
	Logs LogVerifier
	// Directory serves /v1/dir (nil = server.mode is not standalone).
	Directory Directory
	// Importer serves /v1/dir/import (nil = server.mode is not
	// standalone).
	Importer Importer
	// Capture keeps the end of keeping passwords at sign-in in the store;
	// nil returns it to migration.capture_until (nil func = server.mode
	// is not standalone). It returns migrate.ErrNoSource without a server
	// in [migration].
	Capture func(until *time.Time, by, ip string) error
	// Transition keeps the end of the transition period of a profile in
	// the store; nil returns it to transition_until (nil func = no own
	// passwords: 404 not_vault). It returns ErrNotFound for an unknown
	// profile and ErrNotAllowed without the permission of the file
	// (SPEC §32.11).
	Transition func(profile string, until *time.Time, by, ip string) error
	// Privacy serves /v1/privacy (nil = no store); PrivacyOn reports
	// whether the configuration in force has the section (nil = always).
	Privacy   Privacy
	PrivacyOn func() bool
	// Breached serves /v1/breached (nil = server.mode is neither vault
	// nor standalone).
	Breached Breached
	// Ages serves /v1/passwords/expiry (nil = server.mode is neither
	// vault nor standalone).
	Ages PasswordAges
	// Inactivity serves /v1/inactivity and the return of access (nil =
	// server.mode is neither vault nor standalone).
	Inactivity Inactivity
	// SigninHistory answers the selections of sign-ins of /v1/events from the
	// history kept in the store (nil = the buffer of events answers).
	SigninHistory SigninHistory
	// Values serves /v1/config/changes and /v1/dir/users/{id}/changes
	// (nil = 404 no_store).
	Values ValueLog
	// Settings serves /v1/settings (nil = 404 no_store).
	Settings SettingsPanel
	// Admins serves /v1/admins (nil = 404 no_store).
	Admins AdminLister
	// AdminLinks serves /v1/admins/{account}/link on the IPC socket
	// (nil = 404 no_store).
	AdminLinks AdminLinks
	// Names serves /v1/held-names (nil = 404 no_store).
	Names HeldNames
	// Requests answers the requests of the admin console for a
	// permission of the server on the IPC socket (nil = 404).
	Requests ServerRequests
	// Drafts answers the drafts and the values of the console on the IPC
	// socket (nil = 404 no_store).
	Drafts Drafts
	// Approvals serves /v1/approvals (nil = 404 no_store).
	Approvals Approvals
	// Apps serves the applications of the console (nil = 404 no_store).
	Apps ConsoleApps
	// Emergency gives the 2FA secret of the emergency administrator for
	// aldapctl admin totp-show (nil = no web API).
	Emergency EmergencyAdmin
	// Events receives api_call (default Bus).
	Events  events.Sink
	Logger  *slog.Logger
	Version string
	Now     func() time.Time
	// Heartbeat is the SSE keep-alive interval (default 15s).
	Heartbeat time.Duration
	// StreamQueue is the subscription queue of one SSE client (default
	// 1024); a lagging client is backfilled from the ring buffer by seq.
	StreamQueue int
	// StreamBacklog is how many buffered records a stream without
	// Last-Event-ID/since starts with (default 1000): a fresh client never
	// replays the whole ring.
	StreamBacklog int
}

// DefaultMaxStreams is api.max_streams when the configuration says 0.
const DefaultMaxStreams = 64

// Route is one endpoint of the API (docs/openapi.yaml).
type Route struct {
	Method string
	Path   string
	Scope  string
}

type handlerFunc func(s *Server, w http.ResponseWriter, r *http.Request, c *call)

type route struct {
	Route
	h handlerFunc
}

var routeTable = []route{
	{Route{"GET", "/healthz", ScopePublic}, (*Server).handleHealthz},
	{Route{"GET", "/readyz", ScopePublic}, (*Server).handleReadyz},
	{Route{"GET", "/metrics", ScopeMetrics}, (*Server).handleMetrics},
	{Route{"GET", "/v1/status", ScopeStatusRead}, (*Server).handleStatus},
	{Route{"GET", "/v1/upstreams", ScopeStatusRead}, (*Server).handleUpstreams},
	{Route{"POST", "/v1/upstreams/{name}/check", ScopeAdmin}, (*Server).handleUpstreamCheck},
	{Route{"GET", "/v1/profiles", ScopeStatusRead}, (*Server).handleProfiles},
	{Route{"POST", "/v1/profiles", ScopeAdmin}, (*Server).handleAppCreate},
	{Route{"GET", "/v1/profiles/{name}", ScopeAdmin}, (*Server).handleProfileView},
	{Route{"PATCH", "/v1/profiles/{name}", ScopeAdmin}, (*Server).handleAppPatch},
	{Route{"DELETE", "/v1/profiles/{name}", ScopeAdmin}, (*Server).handleAppDelete},
	{Route{"POST", "/v1/profiles/{name}/password", ScopeAdmin}, (*Server).handleAppReissue},
	{Route{"GET", "/v1/profiles/{name}/toml", ScopeAdmin}, (*Server).handleAppExport},
	{Route{"GET", "/v1/profiles/{name}/users", ScopeAdmin}, (*Server).handleProfileUsers},
	{Route{"GET", "/v1/apps/logins", ScopeAdmin}, (*Server).handleTechLogins},
	{Route{"GET", "/v1/locks", ScopeLocksRead}, (*Server).handleLocks},
	{Route{"POST", "/v1/locks", ScopeLocksWrite}, (*Server).handleLockCreate},
	{Route{"DELETE", "/v1/locks/{target}/{key}", ScopeLocksWrite}, (*Server).handleLockDelete},
	{Route{"GET", "/v1/blocks", ScopeLocksRead}, (*Server).handleBlocks},
	{Route{"POST", "/v1/blocks", ScopeLocksWrite}, (*Server).handleBlockCreate},
	{Route{"DELETE", "/v1/blocks/{account}", ScopeLocksWrite}, (*Server).handleBlockDelete},
	{Route{"GET", "/v1/users", ScopeAdmin}, (*Server).handleUsers},
	{Route{"GET", "/v1/users/{account}", ScopeAdmin}, (*Server).handleUser},
	{Route{"POST", "/v1/users/{account}/link", ScopeAdmin}, (*Server).handleUserLink},
	{Route{"DELETE", "/v1/users/{account}/link", ScopeAdmin}, (*Server).handleUserLinkRevoke},
	{Route{"POST", "/v1/users/{account}/totp-link", ScopeAdmin}, (*Server).handleUserTOTPLink},
	{Route{"DELETE", "/v1/users/{account}/totp-link", ScopeAdmin}, (*Server).handleUserTOTPLinkRevoke},
	{Route{"DELETE", "/v1/users/{account}/totp", ScopeAdmin}, (*Server).handleUserTOTPReset},
	{Route{"DELETE", "/v1/users/{account}/password", ScopeAdmin}, (*Server).handleUserPasswordRemove},
	{Route{"GET", "/v1/users/{account}/app-passwords", ScopeAdmin}, (*Server).handleUserAppPasswords},
	{Route{"DELETE", "/v1/users/{account}/app-passwords", ScopeAdmin}, (*Server).handleUserAppPasswordsRevoke},
	{Route{"DELETE", "/v1/users/{account}/app-passwords/{profile}", ScopeAdmin}, (*Server).handleUserAppPasswordRevoke},
	{Route{"POST", "/v1/users/{account}/require-change", ScopeAdmin}, (*Server).handleUserRequireChange},
	{Route{"POST", "/v1/users/{account}/restore-access", ScopeAdmin}, (*Server).handleRestoreAccess},
	{Route{"GET", "/v1/breached", ScopeAdmin}, (*Server).handleBreached},
	{Route{"POST", "/v1/breached/update", ScopeAdmin}, (*Server).handleBreachedUpdate},
	{Route{"GET", "/v1/passwords/expiry", ScopePasswordsRead}, (*Server).handlePasswordExpiry},
	{Route{"GET", "/v1/inactivity", ScopeInactivityRead}, (*Server).handleInactivity},
	{Route{"GET", "/v1/indicators", ScopeLocksRead}, (*Server).handleIndicators},
	{Route{"GET", "/v1/events", ScopeEventsRead}, (*Server).handleEvents},
	{Route{"GET", "/v1/events/stream", ScopeEventsRead}, (*Server).handleStream},
	{Route{"POST", "/v1/lockdown", ScopeLocksWrite}, (*Server).handleLockdown},
	{Route{"GET", "/v1/config", ScopeAdmin}, (*Server).handleConfigGet},
	{Route{"PUT", "/v1/config", ScopeAdmin}, (*Server).handleConfigPut},
	{Route{"POST", "/v1/reload", ScopeAdmin}, (*Server).handleReload},
	{Route{"POST", "/v1/profiles/{name}/sync", ScopeAdmin}, (*Server).handleSync},
	{Route{"GET", "/v1/sync/{profile}/held", ScopeAdmin}, (*Server).handleHeld},
	{Route{"POST", "/v1/sync/{profile}/held", ScopeAdmin}, (*Server).handleHeldDecide},
	{Route{"POST", "/v1/profiles/{name}/test", ScopeAdmin}, (*Server).handleTest},
	{Route{"PUT", "/v1/profiles/{name}/transition", ScopeAdmin}, (*Server).handleTransitionSet},
	{Route{"DELETE", "/v1/profiles/{name}/transition", ScopeAdmin}, (*Server).handleTransitionReset},
	{Route{"POST", "/v1/profiles/{name}/record", ScopeAdmin}, (*Server).handleRecord},
	{Route{"POST", "/v1/baseline/{profile}/learn", ScopeAdmin}, (*Server).handleLearn},
	{Route{"GET", "/v1/admins", ScopeAdmin}, (*Server).handleAdmins},
	{Route{"GET", "/v1/admins/lost", ScopeAdmin}, (*Server).handleLostAdmins},
	{Route{"POST", "/v1/admins/lost", ScopeAdmin}, (*Server).handleConfirmLost},
	{Route{"GET", "/v1/held-names", ScopeAdmin}, (*Server).handleHeldNames},
	{Route{"POST", "/v1/held-names", ScopeAdmin}, (*Server).handleDecideNames},
	{Route{"POST", "/v1/admins/{account}/link", ScopeIPC}, (*Server).handleAdminLink},
	{Route{"DELETE", "/v1/admins/{account}/link", ScopeIPC}, (*Server).handleAdminLinkRevoke},
	{Route{"GET", "/v1/settings", ScopeAdmin}, (*Server).handleSettings},
	{Route{"PUT", "/v1/settings", ScopeAdmin}, (*Server).handleSettingsPut},
	{Route{"GET", "/v1/store", ScopeStatusRead}, (*Server).handleStore},
	{Route{"POST", "/v1/store/unlock", ScopeAdmin}, (*Server).handleStoreUnlock},
	{Route{"GET", "/v1/store/backup", ScopeAdmin}, (*Server).handleStoreBackup},
	{Route{"POST", "/v1/store/backup", ScopeAdmin}, (*Server).handleStoreBackupNow},
	{Route{"GET", "/v1/admin/totp", ScopeIPC}, (*Server).handleAdminTOTP},
	{Route{"GET", "/v1/approvals", ScopeApprovalsRead}, (*Server).handleApprovals},
	{Route{"POST", "/v1/approvals/{id}/approve", ScopeApprovalsDecide}, (*Server).handleSystemApprove},
	{Route{"POST", "/v1/approvals/{id}/deny", ScopeApprovalsDecide}, (*Server).handleSystemDeny},
	{Route{"POST", "/v1/approval-windows", ScopeApprovalsDecide}, (*Server).handleSystemWindow},
	{Route{"POST", "/v1/pairings", ScopeApprovalsRead}, (*Server).handlePairing},
	{Route{"POST", "/v1/approvals/{id}/cancel", ScopeAdmin}, (*Server).handleApprovalCancel},
	{Route{"GET", "/v1/requests", ScopeIPC}, (*Server).handleRequests},
	{Route{"POST", "/v1/requests/revoke-all", ScopeIPC}, (*Server).handleRequestRevokeAll},
	{Route{"GET", "/v1/requests/{code}", ScopeIPC}, (*Server).handleRequest},
	{Route{"POST", "/v1/requests/{code}/approve", ScopeIPC}, (*Server).handleRequestApprove},
	{Route{"POST", "/v1/requests/{code}/reject", ScopeIPC}, (*Server).handleRequestReject},
	{Route{"POST", "/v1/requests/{code}/revoke", ScopeIPC}, (*Server).handleRequestRevoke},
	{Route{"GET", "/v1/drafts", ScopeIPC}, (*Server).handleDrafts},
	{Route{"GET", "/v1/drafts/{account}", ScopeIPC}, (*Server).handleDraft},
	{Route{"DELETE", "/v1/drafts/{account}", ScopeIPC}, (*Server).handleDraftDelete},
	{Route{"GET", "/v1/console/values", ScopeIPC}, (*Server).handleConsoleValues},
	{Route{"POST", "/v1/console/values/reset", ScopeIPC}, (*Server).handleConsoleReset},
	{Route{"GET", "/v1/config/changes", ScopeIPC}, (*Server).handleConfigChanges},
	{Route{"GET", "/v1/privacy/notice", ScopeAdmin}, (*Server).handlePrivacyNotice},
	{Route{"PUT", "/v1/privacy/notice", ScopeAdmin}, (*Server).handlePrivacyDraft},
	{Route{"POST", "/v1/privacy/notice/publish", ScopeAdmin}, (*Server).handlePrivacyPublish},
	{Route{"GET", "/v1/privacy/notice/unread", ScopeAdmin}, (*Server).handleNoticeUnread},
	{Route{"GET", "/v1/privacy/notice/file", ScopeAdmin}, (*Server).handleNoticeFile},
	{Route{"GET", "/v1/privacy/acknowledgements", ScopeAdmin}, (*Server).handlePrivacyAcks},
	{Route{"GET", "/v1/privacy/settings", ScopeAdmin}, (*Server).handlePrivacySettings},
	{Route{"PUT", "/v1/privacy/settings", ScopeAdmin}, (*Server).handlePrivacySettingsPut},
	{Route{"GET", "/v1/privacy/requests", ScopeAdmin}, (*Server).handleDataRequests},
	{Route{"POST", "/v1/privacy/requests", ScopeAdmin}, (*Server).handleDataRequestNew},
	{Route{"GET", "/v1/privacy/requests/{id}", ScopeAdmin}, (*Server).handleDataRequest},
	{Route{"POST", "/v1/privacy/requests/{id}", ScopeAdmin}, (*Server).handleDataRequestClose},
	{Route{"POST", "/v1/privacy/requests/{id}/copy", ScopeAdmin}, (*Server).handleDataCopyForm},
	{Route{"GET", "/v1/privacy/requests/{id}/copy", ScopeAdmin}, (*Server).handleDataCopyFile},
	{Route{"GET", "/v1/privacy/log", ScopeAdmin}, (*Server).handlePrivacyLog},
	{Route{"GET", "/v1/privacy/log/seals", ScopeAdmin}, (*Server).handleLogSeals},
	{Route{"POST", "/v1/privacy/log/verify", ScopeAdmin}, (*Server).handleLogVerify},
	{Route{"GET", "/v1/privacy/planned", ScopeAdmin}, (*Server).handlePlanned},
	{Route{"POST", "/v1/privacy/planned/{id}/postpone", ScopeAdmin}, (*Server).handlePlannedPostpone},
	{Route{"POST", "/v1/privacy/planned/held/confirm", ScopeAdmin}, (*Server).handleHeldConfirm},
	{Route{"GET", "/v1/privacy/breaches", ScopeAdmin}, (*Server).handleBreaches},
	{Route{"POST", "/v1/privacy/breaches", ScopeAdmin}, (*Server).handleBreachNew},
	{Route{"GET", "/v1/privacy/breaches/{id}", ScopeAdmin}, (*Server).handleBreach},
	{Route{"PATCH", "/v1/privacy/breaches/{id}", ScopeAdmin}, (*Server).handleBreachPatch},
	{Route{"GET", "/v1/privacy/register", ScopeAdmin}, (*Server).handleRegister},
	{Route{"GET", "/v1/privacy/compliance", ScopeAdmin}, (*Server).handleCompliance},
	{Route{"GET", "/v1/privacy/recipients", ScopeAdmin}, (*Server).handleRecipients},
	{Route{"POST", "/v1/privacy/compliance/backup", ScopeAdmin}, (*Server).handleBackupMark},
	{Route{"GET", "/v1/dir/ous", ScopeDirRead}, (*Server).handleDirOUs},
	{Route{"POST", "/v1/dir/ous", ScopeDirWrite}, (*Server).handleDirOUCreate},
	{Route{"GET", "/v1/dir/ous/{id}", ScopeDirRead}, (*Server).handleDirOU},
	{Route{"PATCH", "/v1/dir/ous/{id}", ScopeDirWrite}, (*Server).handleDirOUUpdate},
	{Route{"DELETE", "/v1/dir/ous/{id}", ScopeDirWrite}, (*Server).handleDirOUDelete},
	{Route{"GET", "/v1/dir/users", ScopeDirRead}, (*Server).handleDirUsers},
	{Route{"POST", "/v1/dir/users", ScopeDirWrite}, (*Server).handleDirUserCreate},
	{Route{"GET", "/v1/dir/users/{id}", ScopeDirRead}, (*Server).handleDirUser},
	{Route{"PATCH", "/v1/dir/users/{id}", ScopeDirWrite}, (*Server).handleDirUserUpdate},
	{Route{"GET", "/v1/dir/users/{id}/changes", ScopeAdmin}, (*Server).handleDirUserChanges},
	{Route{"DELETE", "/v1/dir/users/{id}", ScopeDirWrite}, (*Server).handleDirUserDelete},
	{Route{"POST", "/v1/dir/users/{id}/restore", ScopeDirWrite}, (*Server).handleDirUserRestore},
	{Route{"POST", "/v1/dir/users/bulk", ScopeDirWrite}, (*Server).handleDirBulk},
	{Route{"POST", "/v1/dir/import", ScopeDirWrite}, (*Server).handleDirImport},
	{Route{"PUT", "/v1/dir/import/capture", ScopeAdmin}, (*Server).handleCaptureSet},
	{Route{"DELETE", "/v1/dir/import/capture", ScopeAdmin}, (*Server).handleCaptureReset},
	{Route{"GET", "/v1/dir/groups", ScopeDirRead}, (*Server).handleDirGroups},
	{Route{"POST", "/v1/dir/groups", ScopeDirWrite}, (*Server).handleDirGroupCreate},
	{Route{"GET", "/v1/dir/groups/{id}", ScopeDirRead}, (*Server).handleDirGroup},
	{Route{"PATCH", "/v1/dir/groups/{id}", ScopeDirWrite}, (*Server).handleDirGroupUpdate},
	{Route{"DELETE", "/v1/dir/groups/{id}", ScopeDirWrite}, (*Server).handleDirGroupDelete},
	{Route{"POST", "/v1/dir/groups/{id}/restore", ScopeDirWrite}, (*Server).handleDirGroupRestore},
	{Route{"GET", "/v1/dir/fields", ScopeDirRead}, (*Server).handleDirFields},
	{Route{"POST", "/v1/dir/fields", ScopeDirWrite}, (*Server).handleDirFieldCreate},
	{Route{"GET", "/v1/dir/fields/{name}", ScopeDirRead}, (*Server).handleDirField},
	{Route{"PATCH", "/v1/dir/fields/{name}", ScopeDirWrite}, (*Server).handleDirFieldUpdate},
	{Route{"DELETE", "/v1/dir/fields/{name}", ScopeDirWrite}, (*Server).handleDirFieldDelete},
	{Route{"POST", "/v1/dir/fields/{name}/restore", ScopeDirWrite}, (*Server).handleDirFieldRestore},
}

// Routes lists every endpoint with its scope.
func Routes() []Route {
	out := make([]Route, len(routeTable))
	for i, r := range routeTable {
		out[i] = r.Route
	}
	return out
}

// Listener kinds: the API, the separate metrics address and the IPC socket.
type kind int

const (
	kindAPI kind = iota
	kindMetrics
	kindIPC
)

// Server serves the API on any number of listeners.
type Server struct {
	o       Options
	log     *slog.Logger
	started time.Time
	auth    atomic.Pointer[authState]

	// ctx ends the SSE streams on Shutdown.
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	servers []*http.Server
	wg      sync.WaitGroup

	// streams counts the open SSE streams; maxStreams (api.max_streams)
	// caps them so an events:read token cannot pin unbounded goroutines
	// and queues.
	streams    atomic.Int64
	maxStreams atomic.Int64

	// copying is held while a copy of the store is downloaded.
	copying sync.Mutex

	// denials counts the refused calls for the event api_denied.
	denials *Denials
}

// New creates a server without tokens; Configure installs them.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Events == nil {
		if o.Bus != nil {
			o.Events = o.Bus
		} else {
			o.Events = events.Discard
		}
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = 15 * time.Second
	}
	if o.StreamQueue <= 0 {
		o.StreamQueue = 1024
	}
	if o.StreamBacklog <= 0 {
		o.StreamBacklog = 1000
	}
	s := &Server{o: o, log: o.Logger, started: o.Now(), denials: NewDenials(o.Events, o.Logger, o.Now)}
	s.maxStreams.Store(DefaultMaxStreams)
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.auth.Store(&authState{buckets: newBuckets(0), replaced: make(chan struct{})})
	return s
}

// Handler returns the API handler for a TCP listener (tokens required).
func (s *Server) Handler() http.Handler { return s.handler(kindAPI) }

// IPCHandler returns the handler of the IPC socket: no token, scope admin.
func (s *Server) IPCHandler() http.Handler { return s.handler(kindIPC) }

// MetricsHandler returns the handler of a separate metrics listener.
func (s *Server) MetricsHandler() http.Handler { return s.handler(kindMetrics) }

func (s *Server) handler(k kind) http.Handler {
	mux := http.NewServeMux()
	for _, rt := range routeTable {
		if k == kindMetrics && rt.Path != "/metrics" && rt.Scope != ScopePublic {
			continue
		}
		mux.Handle(rt.Method+" "+rt.Path, s.wrap(k, rt))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { s.noRoute(k, w, r) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// noRoute answers 405 for a known path with another method, else 404.
func (s *Server) noRoute(k kind, w http.ResponseWriter, r *http.Request) {
	var allow []string
	for _, rt := range routeTable {
		if (k != kindMetrics || rt.Path == "/metrics" || rt.Scope == ScopePublic) && pathMatches(rt.Path, r.URL.Path) {
			allow = append(allow, rt.Method)
		}
	}
	if len(allow) > 0 {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method "+r.Method+" is not allowed")
		return
	}
	writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
}

// pathMatches reports whether path fits the pattern with {param} segments.
func pathMatches(pattern, path string) bool {
	ps, xs := strings.Split(pattern, "/"), strings.Split(path, "/")
	if len(ps) != len(xs) {
		return false
	}
	for i, p := range ps {
		if strings.HasPrefix(p, "{") {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if p != xs[i] {
			return false
		}
	}
	return true
}

// call is the authenticated context of one request.
type call struct {
	kind  kind
	ip    string
	token string
	// sum is the hash of the token and auth are the settings that admitted
	// the call last, for a call that stays open.
	sum  [sha256.Size]byte
	auth *authState
	// admin marks a call on the IPC socket or with a token of the scope
	// admin.
	admin bool
	// readsDir: the caller may read the own directory (dir:read).
	readsDir bool
	// route is the call, denied tells that it was refused and counted for
	// the event api_denied instead of api_call.
	route  route
	denied bool
	// system names the token of a trusted system in the calls of
	// approvals:read and approvals:decide; empty for a token with admin
	// and on the IPC socket.
	system string
}

// actor names who makes the call in the log of actions with personal data
// and in the events of the core.
func (c *call) actor() privacy.Actor {
	a := privacy.Actor{By: c.token, Role: privacy.RoleAPI}
	if c.kind != kindIPC {
		a.IP = c.ip
	}
	return a
}

// role is the role of the console a call acts with on the accounts that
// have one: a token without the scope admin counts as operator (SPEC
// §43.11).
func (c *call) role() string {
	if c.admin {
		return config.RoleAdmin
	}
	return config.RoleOperator
}

// audited reports whether the log of events has an api_call of the call.
// The own directory holds people's data: reading it is audited too.
func (c *call) audited(rt route, status int) bool {
	switch rt.Scope {
	case ScopeLocksWrite, ScopeAdmin, ScopeIPC, ScopePasswordsRead, ScopeInactivityRead, ScopeApprovalsDecide:
		return true
	case ScopeApprovalsRead:
		// A trusted system reads the requests all the time: only a refusal
		// is worth an event.
		return rt.Method != http.MethodGet || c.system == "" || status >= http.StatusBadRequest
	}
	return isDirScope(rt.Scope)
}

// wrap applies the rate limit, authentication, scope and audit to a route.
func (s *Server) wrap(k kind, rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := &call{kind: k, ip: remoteIP(r), route: rt}
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if !c.denied && c.audited(rt, rec.status) {
				s.audit(r, c, rec.status)
			}
		}()
		if s.authorize(rec, r, c, rt.Scope) {
			// The log of actions with personal data names the token
			// (SPEC §27.6).
			r = r.WithContext(privacy.WithActor(r.Context(), c.actor()))
			rt.h(s, rec, r, c)
		}
	})
}

// authorize decides a request; it writes the refusal and returns false.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, c *call, scope string) bool {
	st := s.auth.Load()
	c.auth = st
	if c.kind == kindIPC {
		if scope == ScopeMetrics && !st.metricsEnabled {
			writeError(w, http.StatusNotFound, "not_found", "metrics are disabled")
			return false
		}
		c.token, c.admin, c.readsDir = "ipc", true, true
		if scope == ScopeApprovalsDecide {
			return s.deny(w, r, c, http.StatusForbidden, DeniedSystemOnly, "only a trusted system passes answers of people on")
		}
		return true
	}
	if !st.buckets.take(c.ip, s.o.Now()) {
		w.Header().Set("Retry-After", "1")
		return s.deny(w, r, c, http.StatusTooManyRequests, DeniedRate, "too many requests")
	}
	if scope == ScopeMetrics {
		if !st.metricsEnabled {
			writeError(w, http.StatusNotFound, "not_found", "metrics are disabled")
			return false
		}
		scope = ScopeStatusRead
		if st.metricsPublic {
			scope = ScopePublic
		}
	}
	if scope == ScopePublic {
		return true
	}
	return s.opens(w, r, c, scope)
}

// stillOpens decides again a call that waited, before it answers: what was
// taken from its token meanwhile refuses it as it refuses a new call. It
// writes the refusal and returns false.
func (s *Server) stillOpens(w http.ResponseWriter, r *http.Request, c *call) bool {
	now := s.auth.Load()
	if now == c.auth {
		return true
	}
	c.auth = now
	return c.kind == kindIPC || s.opens(w, r, c, c.route.Scope)
}

// opens decides a call by its token; it writes the refusal and returns
// false.
func (s *Server) opens(w http.ResponseWriter, r *http.Request, c *call, scope string) bool {
	t := c.auth.match(bearer(r))
	if t == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="aldap"`)
		return s.deny(w, r, c, http.StatusUnauthorized, DeniedUnauthorized, "a valid bearer token is required")
	}
	c.token, c.admin, c.readsDir, c.sum = t.name, t.scopes[ScopeAdmin], t.has(ScopeDirRead), t.sum
	if !t.allowedFrom(c.ip) {
		return s.deny(w, r, c, http.StatusForbidden, DeniedSource, "the token is not allowed from this address")
	}
	if t.refused != nil {
		t.refused()
		return s.deny(w, r, c, http.StatusForbidden, DeniedClosed, "the settings of the token do not say where its holder keeps the data of people: set data_location")
	}
	if scope == ScopeIPC {
		// No scope opens the call over TCP, admin included.
		return s.deny(w, r, c, http.StatusForbidden, DeniedIPCOnly, "this call is served on the IPC socket only")
	}
	if !t.has(scope) {
		return s.deny(w, r, c, http.StatusForbidden, DeniedScope, "the token lacks scope "+scope)
	}
	c.system = ""
	if (scope == ScopeApprovalsRead || scope == ScopeApprovalsDecide) && !t.scopes[ScopeAdmin] {
		c.system = t.name
	}
	return true
}

// deny refuses a call for its token, its right or its address and counts it
// for the event api_denied; it returns false.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, c *call, status int, reason, msg string) bool {
	c.denied = true
	d := Denial{Reason: reason, Method: r.Method, Path: c.route.Path, Token: c.token, IP: c.ip}
	if c.kind == kindIPC {
		d.IP = ""
	}
	s.denials.Add(d)
	writeError(w, status, reason, msg)
	return false
}

// audit emits api_call for locks:write, admin and the own directory
// endpoints (SPEC §7, §25.8).
func (s *Server) audit(r *http.Request, c *call, status int) {
	ip := c.ip
	if c.kind == kindIPC {
		ip = "local"
	}
	lvl := events.LevelLow
	if status >= 400 {
		lvl = events.LevelMedium
	}
	ev := events.Event{Event: events.APICall, Level: lvl,
		Data: map[string]any{"method": r.Method, "path": shownPath(r), "token_name": c.token, "client_ip": ip, "status": status}}
	if c.kind != kindIPC {
		ev.ClientIP = c.ip
	}
	s.o.Events.Emit(ev)
}

// shownPath is the path of a call as its event keeps it: the code of a
// request of the console is cut to its first characters, as the event
// server_request shows it.
func shownPath(r *http.Request) string {
	code := r.PathValue("code")
	if len(code) <= shownCode || !strings.HasPrefix(r.URL.Path, "/v1/requests/") {
		return r.URL.Path
	}
	return strings.Replace(r.URL.Path, "/"+code, "/"+code[:shownCode]+"…", 1)
}

// shownCode is how many characters of the code of a request events show.
const shownCode = 2

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// recorder keeps the status for the audit event; Unwrap lets
// http.ResponseController reach Flush and the write deadline.
type recorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// apiError is the error body of every endpoint (SPEC §7).
type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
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

// backendError maps the Backend sentinels to HTTP answers.
func backendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrInvalidConfig):
		writeError(w, http.StatusBadRequest, "invalid_config", err.Error())
	case errors.Is(err, ErrNoConfigFile):
		writeError(w, http.StatusConflict, "no_config_file", err.Error())
	case errors.Is(err, ErrConfigReadOnly):
		writeError(w, http.StatusConflict, "config_read_only", err.Error())
	case errors.Is(err, ErrNotReplica):
		writeError(w, http.StatusConflict, "not_replica", err.Error())
	case errors.Is(err, ErrNoRecordFile):
		writeError(w, http.StatusConflict, "no_record_file", err.Error())
	case errors.Is(err, ErrNotImplemented):
		writeError(w, http.StatusNotImplemented, "not_implemented", err.Error())
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusServiceUnavailable, "timeout", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
	}
}

// CheckTransport refuses a listener that is not on loopback when TLS is
// off (SPEC §3.4 [api].tls). It looks at the bound address, so a host
// name or a wildcard address cannot slip through.
func CheckTransport(addr net.Addr, withTLS bool) error {
	if withTLS {
		return nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a.IP.IsLoopback() {
			return nil
		}
	case *net.UnixAddr:
		return nil
	}
	if isPipe(addr) {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrInsecureListen, addr)
}

// ServeAPI serves the API on ln (TLS when tlsCfg is set). A non-loopback
// listener without TLS is refused and closed.
func (s *Server) ServeAPI(ln net.Listener, tlsCfg *tls.Config) error {
	return s.serve(ln, tlsCfg, kindAPI)
}

// ServeMetrics serves /metrics (and the health endpoints) on a separate listener.
func (s *Server) ServeMetrics(ln net.Listener, tlsCfg *tls.Config) error {
	return s.serve(ln, tlsCfg, kindMetrics)
}

// isPipe reports a Windows named pipe listener (go-winio reports the
// network "pipe"); it is local only and restricted by its ACL.
func isPipe(addr net.Addr) bool { return addr.Network() == "pipe" }

// ServeIPC serves the IPC socket or named pipe (no token, scope admin).
func (s *Server) ServeIPC(ln net.Listener) error {
	if _, ok := ln.Addr().(*net.UnixAddr); !ok && !isPipe(ln.Addr()) {
		_ = ln.Close() //nolint:errcheck // refused listener
		return fmt.Errorf("ipc: %s is not a unix socket or a named pipe", ln.Addr())
	}
	return s.serve(ln, nil, kindIPC)
}

func (s *Server) serve(ln net.Listener, tlsCfg *tls.Config, k kind) error {
	if err := CheckTransport(ln.Addr(), tlsCfg != nil); err != nil {
		_ = ln.Close() //nolint:errcheck // refused listener
		return err
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	hs := &http.Server{
		Handler:           s.handler(k),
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
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("api listener stopped", "addr", ln.Addr().String(), "err", err)
		}
	}()
	s.log.Info("api listening", "addr", ln.Addr().String(), "tls", tlsCfg != nil, "kind", kindName(k))
	return nil
}

func kindName(k kind) string {
	switch k {
	case kindIPC:
		return "ipc"
	case kindMetrics:
		return "metrics"
	case kindAPI:
	}
	return "api"
}

// Shutdown ends the SSE streams and stops every listener within ctx.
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
