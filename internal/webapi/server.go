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
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/profile"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/totp"
)

// Request fields of the web containers. The session and the CSRF token
// travel in headers, so they never reach a URL or a log of one. The
// address and the browser of the person are given by the web container;
// the core takes them only from an authenticated web client (SPEC §20.2).
const (
	HeaderSession     = "X-Aldap-Session"
	HeaderCSRF        = "X-Aldap-Csrf"
	HeaderClientAddr  = "X-Aldap-Client-Addr"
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
	maxAgentBytes    = 256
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
	// Counters keeps the sign-in counters across restarts (nil = memory).
	Counters CounterStore
	Events   events.Sink
	Logger   *slog.Logger
	Now      func() time.Time
	// Rand is the source of session identifiers and CSRF tokens (default
	// crypto/rand).
	Rand io.Reader
	// Sleep waits d or until ctx ends (default a timer); a failed sign-in
	// is padded with it.
	Sleep func(ctx context.Context, d time.Duration)
}

// Route is one call of the web API (docs/openapi.yaml).
type Route struct {
	Method string
	Path   string
	// App is the role a web client needs: admin or portal.
	App string
	// Session marks a call that needs a signed-in session; with a method
	// that changes state it also needs the CSRF token of the session.
	Session bool
	// MinRole is the lowest administrator role allowed ("" = any).
	MinRole string
	// Sensitive marks an action that asks for a fresh 2FA code (SPEC §21.1).
	Sensitive bool
}

type handlerFunc func(s *Server, w http.ResponseWriter, r *http.Request, c *call)

type route struct {
	Route
	h handlerFunc
}

var routeTable = []route{
	{Route{Method: "GET", Path: adminPrefix + "info", App: AppAdmin}, (*Server).handleAdminInfo},
	{Route{Method: "POST", Path: adminPrefix + "login", App: AppAdmin}, (*Server).handleAdminLogin},
	{Route{Method: "GET", Path: adminPrefix + "session", App: AppAdmin, Session: true}, (*Server).handleSession},
	{Route{Method: "POST", Path: adminPrefix + "logout", App: AppAdmin, Session: true}, (*Server).handleLogout},
	{Route{Method: "POST", Path: adminPrefix + "step-up", App: AppAdmin, Session: true}, (*Server).handleStepUp},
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

// state is the configuration-dependent part; Configure swaps it.
type state struct {
	clients   []client
	lim       limits
	idle      time.Duration
	full      time.Duration
	stepUp    time.Duration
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

	// slots bounds the password checks in progress; floor is the moving
	// average of their duration, the least time a failed sign-in takes.
	slots chan struct{}
	floor atomic.Int64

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
	s := &Server{o: o, log: o.Logger, routes: routeTable, slots: make(chan struct{}, hashSlots)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.state.Store(&state{idle: config.WebMinSessionIdle, full: config.WebMinSessionIdle, stepUp: config.WebMinStepUpAfter})
	s.sessions = newSessions(o.Rand, func(string) (time.Duration, time.Duration) {
		st := s.state.Load()
		return st.idle, st.full
	})
	s.counters = newCounters(store.BucketWebCounters, o.Counters, o.Logger)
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

// Configure installs the web clients, the session lifetimes, the
// emergency administrator of [web] and the sign-in limits, which are the
// values of [ratelimit] counted apart from the LDAP limits. The previous
// state stays on error. Sessions of the emergency administrator end when
// its name, hash or secret changes.
func (s *Server) Configure(w config.Web, rl config.Ratelimit, res SecretResolver) error {
	st := &state{
		idle: w.Admin.SessionIdle.D(), full: w.Admin.SessionMax.D(), stepUp: w.Admin.StepUpAfter.D(),
		lim: limits{
			ip:      limit{max: rl.IP.MaxFailures, window: rl.IP.Window.D(), lock: rl.IP.LockDuration.D()},
			account: limit{max: rl.Account.MaxFailures, window: rl.Account.Window.D(), lock: rl.Account.LockDuration.D()},
		},
	}
	for i := range w.Clients {
		cc := &w.Clients[i]
		v, _, err := res.Resolve(cc.TokenSource())
		if err != nil {
			return fmt.Errorf("web.client[%d].token: %w", i, err)
		}
		tok := strings.TrimSpace(v.Reveal())
		v.Wipe()
		if len(tok) < MinTokenBytes {
			return fmt.Errorf("web.client[%d].token: must be at least %d bytes", i, MinTokenBytes)
		}
		c := client{name: cc.Name, role: cc.Role, sum: sha256.Sum256([]byte(tok))}
		for j := range st.clients {
			if subtle.ConstantTimeCompare(st.clients[j].sum[:], c.sum[:]) == 1 {
				return fmt.Errorf("web.client[%d].token: same value as web.client[%d] (%q); every token must be distinct", i, j, st.clients[j].name)
			}
		}
		for _, cidr := range cc.AllowCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return fmt.Errorf("web.client[%d].allow_cidrs: %w", i, err)
			}
			c.nets = append(c.nets, p.Masked())
		}
		st.clients = append(st.clients, c)
	}
	if w.Admin.EmergencySet() {
		em, err := loadEmergency(&w.Admin, res)
		if err != nil {
			return err
		}
		st.emergency = em
	}
	old := s.state.Swap(st)
	if old != nil && old.emergency != nil && (st.emergency == nil || st.emergency.print != old.emergency.print) {
		s.emu.Lock()
		s.lastStep = 0
		s.emu.Unlock()
		if n := s.sessions.endWhere(func(x *session) bool { return x.kind == KindEmergency }); n > 0 {
			s.log.Info("emergency administrator changed, its sessions ended", "sessions", n)
		}
	}
	if st.emergency != nil && s.floor.Load() == 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// A probe: it measures one check, so the first refusals are padded too.
			if _, err := s.verifyPassword(s.ctx, st.emergency.hash, nil); err != nil {
				s.log.Debug("web sign-in probe skipped", "err", err)
			}
		}()
	}
	return nil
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
	// reports them.
	ip    string
	agent string
	// sess is a copy of the session; sid is its key in the table.
	sess *session
	sid  [sha256.Size]byte
	st   *state
}

// serve decides a request: the web client by token and source, its role
// against the application of the path, then the route, the session, the
// CSRF token, the administrator role and the age of the 2FA check.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	st := s.state.Load()
	source := remoteIP(r)
	cl := matchClient(st.clients, bearer(r))
	if cl == nil {
		s.log.Warn("web api call without a valid client token", "source", source, "path", r.URL.Path)
		w.Header().Set("WWW-Authenticate", `Bearer realm="aldap-web"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "a valid web client token is required")
		return
	}
	if !cl.allowedFrom(source) {
		s.log.Warn("web api call from an address outside allow_cidrs", "client", cl.name, "source", source)
		writeError(w, http.StatusForbidden, "forbidden_source", "the token is not allowed from this address")
		return
	}
	app := appOf(r.URL.Path)
	if app == "" {
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return
	}
	if cl.role != app {
		s.log.Warn("web api call with the token of another role", "client", cl.name, "role", cl.role, "path", r.URL.Path)
		writeError(w, http.StatusForbidden, "wrong_role", "the token does not open the calls of this application")
		return
	}
	rt, allow := s.lookup(r.Method, r.URL.Path)
	if rt == nil {
		if len(allow) > 0 {
			w.Header().Set("Allow", strings.Join(allow, ", "))
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method "+r.Method+" is not allowed")
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return
	}
	c := &call{client: cl.name, app: app, st: st, agent: cleanAgent(r.Header.Get(HeaderClientAgent))}
	addr, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(HeaderClientAddr)))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", HeaderClientAddr+" must be the address of the person's browser")
		return
	}
	c.ip = addr.Unmap().String()
	if rt.Session && !s.authorize(w, r, c, rt) {
		return
	}
	rt.h(s, w, r, c)
}

// authorize checks the session rules of a route; it writes the refusal.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, c *call, rt *route) bool {
	now := s.o.Now()
	sess, sid, ok := s.sessions.get(c.app, r.Header.Get(HeaderSession), now)
	if !ok {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return false
	}
	c.sess, c.sid = &sess, sid
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !sess.csrfOK(r.Header.Get(HeaderCSRF)) {
		writeError(w, http.StatusForbidden, "csrf_failed", "the request does not carry the token of the session")
		return false
	}
	if rt.MinRole != "" && roleRank[sess.role] < roleRank[rt.MinRole] {
		writeError(w, http.StatusForbidden, "forbidden", "the role does not allow this action")
		return false
	}
	if rt.Sensitive && now.Sub(sess.verified) > c.st.stepUp {
		writeError(w, http.StatusForbidden, "step_up_required", "a fresh 2FA code is required")
		return false
	}
	return true
}

// lookup finds the route of a method and a path; allow lists the methods
// of the path when only the method differs.
func (s *Server) lookup(method, path string) (*route, []string) {
	var allow []string
	for i := range s.routes {
		rt := &s.routes[i]
		if rt.Path != path {
			continue
		}
		if rt.Method == method {
			return rt, nil
		}
		allow = append(allow, rt.Method)
	}
	return nil, allow
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// cleanAgent keeps the printable start of a User-Agent.
func cleanAgent(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxAgentBytes {
		s = strings.ToValidUTF8(s[:maxAgentBytes], "")
	}
	return s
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

func writeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "response encoding failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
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
	s.counters.sweep(s.state.Load().lim, now)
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
}
