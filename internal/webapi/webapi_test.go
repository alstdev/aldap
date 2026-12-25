package webapi

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/profile"
	"aldap/internal/secret"
	"aldap/internal/totp"
)

// Example values of the tests (never real credentials).
const (
	adminToken  = "admin-token-0123456789abcdef-0123456789"
	portalToken = "portal-token-0123456789abcdef-012345678"
	rescueUser  = "rescue"
	rescuePass  = "correct horse battery staple 1"
	browserIP   = "203.0.113.7"
	webSource   = "192.0.2.10:40000"
)

// rescueSecret is the 2FA secret of the test emergency administrator.
var rescueSecret = []byte("0123456789abcdefghij")

// rescueHash is computed once: argon2id at the lowest accepted cost.
var rescueHash = sync.OnceValue(func() string {
	h, err := profile.HashPassword([]byte(rescuePass), profile.Argon2Params{Time: 1, Memory: config.Argon2MinMemoryKiB, Threads: 1, KeyLen: 32, SaltLen: 16})
	if err != nil {
		panic(err)
	}
	return h.String()
})

// sink collects events.
type sink struct {
	mu sync.Mutex
	ev []events.Event
}

func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = append(s.ev, e)
}

func (s *sink) all() []events.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]events.Event(nil), s.ev...)
}

func (s *sink) count(kind, reason string) int {
	n := 0
	for _, e := range s.all() {
		if e.Event == kind && (reason == "" || e.Reason == reason) {
			n++
		}
	}
	return n
}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
	// after runs once the clock moved forward (env: the script of the
	// console pages signs while the time passes).
	after func(now time.Time)
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	now, after := c.t, c.after
	c.mu.Unlock()
	if after != nil {
		after(now)
	}
}

// env is a configured server with its collaborators.
type env struct {
	t    *testing.T
	s    *Server
	ev   *sink
	clk  *clock
	logs *bytes.Buffer
	web  config.Web
	rl   config.Ratelimit
	// slept collects the paddings of failed sign-ins.
	slept []time.Duration
	// lazyBrowser stops the browser of the tests from signing while the
	// clock moves: the tests of the key of the session set it.
	lazyBrowser bool
	// cookies are the cookies a 2FA code replaced, with the new ones.
	cookies map[string]string
}

type envOpt func(*config.Web, *config.Ratelimit, *Options)

func withoutEmergency(w *config.Web, _ *config.Ratelimit, _ *Options) {
	w.Admin.EmergencyUser, w.Admin.EmergencyPasswordHash, w.Admin.EmergencyTOTPSecret = "", "", ""
}

func withCounters(st CounterStore) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Counters = st }
}

func testWeb() config.Web {
	w := config.Default().Web
	w.Listen = "127.0.0.1:0"
	w.TLS.Builtin = true
	w.Clients = []config.WebClient{
		{Name: "panel", Role: config.WebRoleAdmin, Token: adminToken, AllowCIDRs: []string{"192.0.2.0/24"}},
		{Name: "page", Role: config.WebRolePortal, Token: portalToken, AllowCIDRs: []string{"192.0.2.0/24"}},
	}
	w.Admin.EmergencyUser = rescueUser
	w.Admin.EmergencyPasswordHash = secret.Inline(rescueHash())
	w.Admin.EmergencyTOTPSecret = secret.Inline(totp.EncodeSecret(rescueSecret))
	return w
}

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	e := &env{t: t, ev: &sink{}, clk: &clock{t: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}, logs: &bytes.Buffer{}}
	e.web, e.rl = testWeb(), config.Default().Ratelimit
	o := Options{Mode: "proxy", Events: e.ev, Now: e.clk.now, Logger: slog.New(slog.NewJSONHandler(&lockedWriter{w: e.logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	o.Sleep = func(_ context.Context, d time.Duration) { e.slept = append(e.slept, d) }
	for _, opt := range opts {
		opt(&e.web, &e.rl, &o)
	}
	e.s = New(o)
	if err := e.s.Configure(e.web, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	e.clk.after = func(now time.Time) {
		if !e.lazyBrowser {
			e.s.sessions.signAll(now)
		}
	}
	t.Cleanup(func() {
		e.s.Shutdown(context.Background())
		schematest.CheckEvents(t, e.ev.all()...)
	})
	return e
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// req describes one call of a web container.
type req struct {
	method, path string
	token        string
	source       string // RemoteAddr; default webSource
	addr         string // browser address; default browserIP, "-" = no header
	session      string
	csrf         string
	body         any
	raw          string // body as is, instead of body
	contentType  string
	agent        string
	proxied      bool // addr is the one of a reverse proxy
	// oldCookie sends session as it is: the browser of the tests goes on
	// with the cookie the core gave it last after a 2FA code.
	oldCookie bool
}

type resp struct {
	status int
	body   []byte
	header http.Header
}

func (r resp) code() string {
	var e apiError
	_ = json.Unmarshal(r.body, &e)
	return e.Code
}

func (e *env) do(q req) resp {
	e.t.Helper()
	if l, ok := q.body.(LoginRequest); ok && l.Key == "" {
		// The browser of the tests creates its key like the page does.
		l.Key = testKey.text
		q.body = l
	}
	var body io.Reader
	ct := q.contentType
	switch {
	case q.raw != "":
		body = strings.NewReader(q.raw)
	case q.body != nil:
		b, err := json.Marshal(q.body)
		if err != nil {
			e.t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	if body != nil && ct == "" {
		ct = "application/json"
	}
	r := httptest.NewRequestWithContext(context.Background(), q.method, q.path, body)
	r.RemoteAddr = webSource
	if q.source != "" {
		r.RemoteAddr = q.source
	}
	if q.token != "" {
		r.Header.Set("Authorization", "Bearer "+q.token)
	}
	switch q.addr {
	case "":
		r.Header.Set(HeaderClientAddr, browserIP)
	case "-":
	default:
		r.Header.Set(HeaderClientAddr, q.addr)
	}
	if q.proxied {
		r.Header.Set(HeaderClientProxy, "1")
	}
	if q.session != "" {
		for next := e.cookies[q.session]; next != "" && !q.oldCookie; next = e.cookies[q.session] {
			q.session = next
		}
		r.Header.Set(HeaderSession, q.session)
	}
	if q.csrf != "" {
		r.Header.Set(HeaderCSRF, q.csrf)
	}
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	r.Header.Set(HeaderClientAgent, cmp.Or(q.agent, "Mozilla/5.0 (test)"))
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)
	if next := w.Header().Get(HeaderSession); next != "" && !q.oldCookie {
		if e.cookies == nil {
			e.cookies = map[string]string{}
		}
		e.cookies[q.session] = next
	}
	return resp{status: w.Code, body: w.Body.Bytes(), header: w.Header()}
}

// code returns the 2FA code of the emergency administrator now.
func (e *env) code() string { return totp.Code(rescueSecret, totp.Step(e.clk.now())) }

// login signs the emergency administrator in. The clock moves one 2FA
// step first, so every call has a code that was not used before.
func (e *env) login() Login {
	e.t.Helper()
	e.clk.add(totp.Period)
	r := e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken,
		body: LoginRequest{Kind: KindEmergency, Username: rescueUser, Password: rescuePass, Code: e.code()}})
	if r.status != http.StatusOK {
		e.t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil {
		e.t.Fatal(err)
	}
	return l
}

// TestClientAuth_EveryRoute is scenario 83: a call without a token, with
// the token of the other role or from an address outside allow_cidrs is
// refused on every route of both roles, before anything else is looked at.
func TestClientAuth_EveryRoute(t *testing.T) {
	e := newEnv(t)
	tokens := map[string]string{AppAdmin: adminToken, AppPortal: portalToken}
	other := map[string]string{AppAdmin: portalToken, AppPortal: adminToken}
	routes := Routes()
	// Paths that are no route yet must not tell a wrong token from a right one either.
	for _, p := range []string{adminPrefix + "users", adminPrefix + "no-such-call", portalPrefix + "login", portalPrefix + "no-such-call"} {
		for _, m := range []string{"GET", "POST", "DELETE"} {
			routes = append(routes, Route{Method: m, Path: p, App: appOf(p)})
		}
	}
	seen := map[string]bool{}
	for _, rt := range routes {
		seen[rt.App] = true
		name := rt.Method + " " + rt.Path
		for _, tc := range []struct {
			name   string
			q      req
			status int
			code   string
		}{
			{"no token", req{}, http.StatusUnauthorized, "unauthorized"},
			{"unknown token", req{token: strings.Repeat("x", 40)}, http.StatusUnauthorized, "unauthorized"},
			{"token of the other role", req{token: other[rt.App]}, http.StatusForbidden, "wrong_role"},
			{"outside allow_cidrs", req{token: tokens[rt.App], source: "198.51.100.9:1234"}, http.StatusForbidden, "forbidden_source"},
		} {
			q := tc.q
			q.method, q.path = rt.Method, rt.Path
			// A full, valid request otherwise: the refusal must come from the token alone.
			q.body = LoginRequest{Kind: KindEmergency, Username: rescueUser, Password: rescuePass, Code: e.code()}
			if r := e.do(q); r.status != tc.status || r.code() != tc.code {
				t.Errorf("%s, %s: %d %s, want %d %s", name, tc.name, r.status, r.code(), tc.status, tc.code)
			}
		}
	}
	if !seen[AppAdmin] || !seen[AppPortal] {
		t.Fatalf("routes of both roles must be covered: %v", seen)
	}
	if n := e.s.sessions.len(); n != 0 {
		t.Errorf("%d sessions after refused calls", n)
	}
	e.s.denials.Flush()
	refusals := 0
	for _, ev := range e.ev.all() {
		if ev.Event != events.APIDenied {
			t.Errorf("refused web clients must not reach the sign-in: event %+v", ev)
			continue
		}
		refusals++
	}
	if refusals == 0 {
		t.Error("no event of a refused web client")
	}
	// Outside both prefixes there is nothing, with a valid token too.
	for _, p := range []string{"/", "/v1/status", "/v1/web", "/v1/users", "/healthz"} {
		if r := e.do(req{method: "GET", path: p, token: adminToken}); r.status != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", p, r.status)
		}
	}
}

// TestRouteTable checks the shape of the table: every path under the
// prefix of its role, sensitive actions behind a session.
func TestRouteTable(t *testing.T) {
	seen := map[string]bool{}
	for _, rt := range Routes() {
		if appOf(rt.Path) != rt.App || rt.App == "" {
			t.Errorf("%s %s: role %q does not match the prefix", rt.Method, rt.Path, rt.App)
		}
		if (rt.Sensitive || rt.MinRole != "") && !rt.Session {
			t.Errorf("%s %s: a role or a fresh code needs a session", rt.Method, rt.Path)
		}
		if rt.MinRole != "" && roleRank[rt.MinRole] == 0 {
			t.Errorf("%s %s: unknown role %q", rt.Method, rt.Path, rt.MinRole)
		}
		if k := rt.Method + " " + rt.Path; seen[k] {
			t.Errorf("%s listed twice", k)
		} else {
			seen[k] = true
		}
	}
}

func TestRequestShape(t *testing.T) {
	e := newEnv(t)
	login := adminPrefix + "login"
	good := `{"kind":"emergency","username":"rescue","password":"x","code":"000000"}`
	for _, tc := range []struct {
		name   string
		q      req
		status int
		code   string
	}{
		{"wrong method", req{method: "GET", path: login}, http.StatusMethodNotAllowed, "method_not_allowed"},
		{"unknown call", req{method: "GET", path: adminPrefix + "nothing"}, http.StatusNotFound, "not_found"},
		{"no browser address", req{method: "GET", path: adminPrefix + "info", addr: "-"}, http.StatusBadRequest, "bad_request"},
		{"browser address is not an address", req{method: "GET", path: adminPrefix + "info", addr: "example.org"}, http.StatusBadRequest, "bad_request"},
		{"not JSON content type", req{method: "POST", path: login, raw: good, contentType: "text/plain"}, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"not JSON", req{method: "POST", path: login, raw: "{"}, http.StatusBadRequest, "bad_request"},
		{"unknown field", req{method: "POST", path: login, raw: `{"kind":"emergency","admin":true}`}, http.StatusBadRequest, "bad_request"},
		{"two values", req{method: "POST", path: login, raw: good + good}, http.StatusBadRequest, "bad_request"},
		{"huge body", req{method: "POST", path: login, raw: `{"kind":"emergency","password":"` + strings.Repeat("a", maxBodyBytes) + `"}`}, http.StatusBadRequest, "bad_request"},
		{"unknown kind", req{method: "POST", path: login, raw: `{"kind":"root","username":"a","password":"b","code":"000000"}`}, http.StatusBadRequest, "bad_request"},
	} {
		q := tc.q
		q.token = adminToken
		r := e.do(q)
		if r.status != tc.status || r.code() != tc.code {
			t.Errorf("%s: %d %s, want %d %s", tc.name, r.status, r.code(), tc.status, tc.code)
		}
		if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", tc.name, r.header)
		}
		if bytes.Contains(r.body, []byte("aaaa")) {
			t.Errorf("%s: the refusal repeats the body", tc.name)
		}
	}
	if r := e.do(req{method: "GET", path: login, token: adminToken}); r.header.Get("Allow") != "POST" {
		t.Errorf("Allow = %q", r.header.Get("Allow"))
	}
	if n := e.ev.count(events.WebLoginFail, ""); n != 0 {
		t.Errorf("a malformed request is not a sign-in: %d events", n)
	}
}

// TestSession_Lifetime is scenario 84: the idle time, the full lifetime,
// and the end of every session with the process.
func TestSession_Lifetime(t *testing.T) {
	e := newEnv(t)
	idle, full := e.web.Admin.SessionIdle.D(), e.web.Admin.SessionMax.D()
	get := func(l Login) resp {
		return e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session})
	}
	l := e.login()
	if l.Role != config.RoleAdmin || l.Kind != KindEmergency || l.Account != rescueUser || l.StepUpRequired {
		t.Fatalf("session = %+v", l.SessionInfo)
	}
	if want := e.clk.now().Add(idle); !l.Expires.Equal(want) {
		t.Errorf("expires %v, want %v", l.Expires, want)
	}
	// Activity keeps the session up to the full lifetime, not beyond.
	e.clk.add(idle - time.Second)
	if r := get(l); r.status != http.StatusOK {
		t.Fatalf("just before the idle time: %d", r.status)
	}
	e.clk.add(idle)
	if r := get(l); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("after the idle time: %d %s", r.status, r.code())
	}
	if r := get(l); r.status != http.StatusUnauthorized {
		t.Fatalf("an expired session came back: %d", r.status)
	}
	l = e.login()
	start := e.clk.now()
	var last time.Time
	for e.clk.now().Sub(start) < full-idle/2 {
		e.clk.add(idle / 2)
		r := get(l)
		if r.status != http.StatusOK {
			t.Fatalf("active session ended after %v: %d", e.clk.now().Sub(start), r.status)
		}
		var info SessionInfo
		if err := json.Unmarshal(r.body, &info); err != nil {
			t.Fatal(err)
		}
		last = info.Expires
	}
	if want := start.Add(full); !last.Equal(want) {
		t.Errorf("near the end the session expires at %v, want the full lifetime %v", last, want)
	}
	e.clk.add(idle / 2)
	if r := get(l); r.status != http.StatusUnauthorized {
		t.Fatalf("after the full lifetime: %d", r.status)
	}
	// Unknown, empty and malformed identifiers answer alike.
	for _, id := range []string{"", "x", strings.Repeat("A", 43), l.CSRF} {
		if r := get(Login{Session: id}); r.status != http.StatusUnauthorized || r.code() != "session_required" {
			t.Errorf("session %q: %d %s", id, r.status, r.code())
		}
	}
	// A restart of the core ends the sessions: they live in memory only.
	l = e.login()
	e2 := newEnv(t)
	if r := e2.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session}); r.status != http.StatusUnauthorized {
		t.Errorf("a session survived a new process: %d", r.status)
	}
	// A session of the panel is not a session of the user page.
	if e.s.sessions.get(AppPortal, l.Session, browserIP, e.clk.now(), true).ok {
		t.Error("an admin session opened the user page")
	}
}

// countingReader counts what is read from the random source.
type countingReader struct {
	r io.Reader
	n []int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.n = append(c.n, len(p))
	return c.r.Read(p)
}

// TestSession_Identifier is the rest of scenario 84: the identifier is
// 256 bits from the cryptographic source and is not kept as it is.
func TestSession_Identifier(t *testing.T) {
	if New(Options{}).o.Rand != rand.Reader {
		t.Fatal("the default random source is not crypto/rand")
	}
	cr := &countingReader{r: rand.Reader}
	e := newEnv(t, func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Rand = cr })
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		l := e.login()
		for _, v := range []string{l.Session, l.CSRF} {
			b, err := base64.RawURLEncoding.DecodeString(v)
			if err != nil || len(b) != 32 {
				t.Fatalf("%d bytes (%v), want 32", len(b), err)
			}
			if seen[v] {
				t.Fatal("a value was issued twice")
			}
			seen[v] = true
		}
		if l.Session == l.CSRF {
			t.Fatal("the CSRF token is the session identifier")
		}
	}
	// Besides them, 16 bytes of the name of the session on the account
	// page (SPEC §42.14).
	if want := slices.Repeat([]int{32, 32, 16}, 5); !slices.Equal(cr.n, want) {
		t.Fatalf("random reads %v, want two of 32 bytes and the name per session", cr.n)
	}
	// The table holds hashes: neither value can be read back from it.
	e.s.sessions.mu.Lock()
	for k, s := range e.s.sessions.m {
		for v := range seen {
			raw, _ := base64.RawURLEncoding.DecodeString(v)
			if bytes.Equal(k[:], raw) || bytes.Equal(s.csrf[:], raw) || strings.Contains(v, s.mark) {
				t.Error("the table keeps a session secret as issued")
			}
		}
	}
	e.s.sessions.mu.Unlock()
	// A failing random source refuses the sign-in instead of issuing a weak value.
	bad := newEnv(t, func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Rand = strings.NewReader("short") })
	bad.clk.add(totp.Period)
	r := bad.do(req{method: "POST", path: adminPrefix + "login", token: adminToken,
		body: LoginRequest{Kind: KindEmergency, Username: rescueUser, Password: rescuePass, Code: bad.code()}})
	if r.status != http.StatusServiceUnavailable || bad.s.sessions.len() != 0 {
		t.Errorf("sign-in without randomness: %d, %d sessions", r.status, bad.s.sessions.len())
	}
}

func TestSession_Bounds(t *testing.T) {
	e := newEnv(t)
	var all []Login
	for i := 0; i < maxSessionsPerAccount+2; i++ {
		all = append(all, e.login())
	}
	if n := e.s.sessions.len(); n != maxSessionsPerAccount {
		t.Fatalf("%d sessions of one account, want %d", n, maxSessionsPerAccount)
	}
	get := func(l Login) int {
		return e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session}).status
	}
	if get(all[0]) != http.StatusUnauthorized || get(all[1]) != http.StatusUnauthorized || get(all[len(all)-1]) != http.StatusOK {
		t.Error("the oldest sessions of the account must end first")
	}
	if n := e.s.EndSessions(AppAdmin, KindEmergency); n != maxSessionsPerAccount || e.s.sessions.len() != 0 {
		t.Errorf("EndSessions ended %d", n)
	}
	// Expired sessions are swept.
	e.login()
	e.clk.add(e.web.Admin.SessionMax.D())
	e.s.Sweep()
	if e.s.sessions.len() != 0 {
		t.Error("an expired session was not swept")
	}
}

// TestCSRF is scenario 85: a call that changes state without the CSRF
// token of its session, or with the token of another session, is refused.
func TestCSRF(t *testing.T) {
	var page *fakePortal
	e := newEnv(t, func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		page = newFakePortal(o.Now)
		o.Portal = page
		// The calls of the own directory exist: the check refuses before
		// the directory is used.
		o.Own = unreachableOwn{}
		o.Privacy = newFakePrivacy(1)
	})
	a, b := e.login(), e.login()
	user := page.add(&fakeUser{key: "k-uma", name: "uma", password: "Own-Password-of-Uma-1"})
	checked := map[string]int{}
	for _, rt := range Routes() {
		if !rt.Session || rt.Method == http.MethodGet {
			continue
		}
		// A session of the application and of the step the call belongs
		// to: only the token is missing.
		token, session, other := adminToken, a.Session, b.CSRF
		if rt.App == AppPortal {
			step := rt.Step
			if step == stepAny {
				step = ""
			}
			pa, pb := e.userSession(user, step), e.userSession(user, step)
			token, session, other = portalToken, pa.Session, pb.CSRF
		}
		checked[rt.App]++
		for name, tok := range map[string]string{"no token": "", "token of another session": other, "the session identifier": session, "garbage": "x"} {
			r := e.do(req{method: rt.Method, path: rt.Path, token: token, session: session, csrf: tok, body: map[string]string{}})
			if r.status != http.StatusForbidden || r.code() != "csrf_failed" {
				t.Errorf("%s %s, %s: %d %s", rt.Method, rt.Path, name, r.status, r.code())
			}
		}
		// The number of sessions of one account is bounded: the ones of
		// this call make room for those of the next.
		e.s.EndSessions(AppPortal, user.key)
	}
	if checked[AppAdmin] == 0 || checked[AppPortal] == 0 {
		t.Fatalf("calls of both applications must be covered: %v", checked)
	}
	if user.password != "Own-Password-of-Uma-1" || page.checks != 0 {
		t.Error("a call without the CSRF token reached the user page")
	}
	if r := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: a.Session}); r.status != http.StatusOK {
		t.Fatalf("a refused call ended the session: %d", r.status)
	}
	if r := e.do(req{method: "POST", path: adminPrefix + "logout", token: adminToken, session: a.Session, csrf: a.CSRF}); r.status != http.StatusNoContent {
		t.Fatalf("sign-out: %d %s", r.status, r.body)
	}
	if r := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: a.Session}); r.status != http.StatusUnauthorized {
		t.Errorf("the session works after the sign-out: %d", r.status)
	}
	if r := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: b.Session}); r.status != http.StatusOK {
		t.Errorf("the sign-out ended another session: %d", r.status)
	}
}
