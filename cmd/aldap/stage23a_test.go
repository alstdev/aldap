package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/profile"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/testdir"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// Made-up values of the web API tests.
const (
	tWebToken    = "S3CR3T-web-panel-0123456789abcdef0123456789"
	tWebToken2   = "S3CR3T-web-panel-fedcba9876543210fedcba9876"
	tRescueUser  = "rescue"
	tRescuePass  = "S3CR3T-rescue-passphrase-4c1"
	tBrowserAddr = "198.51.100.7"
	tWebAPIToken = "S3CR3T-api-webtest-0123456789abcdef01234"
)

// webClock is the clock of the web API in these tests: a 2FA code is
// accepted once, so every sign-in moves it to the next step.
type webClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *webClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *webClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// webBench is a configuration with [web], an admin client and an
// emergency administrator, and what a test needs to call it.
type webBench struct {
	dc        *testdir.Server
	path      string
	caDir     string
	tokenFile string
	web       string
	api       string
	secret    []byte
	clk       *webClock
	logs      *safeBuffer
}

// webTOML writes the files of [web] with an admin client and an emergency
// administrator and returns the tables; [web.admin] is the last one, so
// its role groups can follow.
func webTOML(t *testing.T, webPort int) (text, tokenFile string, sec []byte) {
	t.Helper()
	dir := t.TempDir()
	h, err := profile.HashPassword([]byte(tRescuePass), profile.Argon2Params{Time: 1, Memory: config.Argon2MinMemoryKiB, Threads: 1, KeyLen: 32, SaltLen: 16})
	if err != nil {
		t.Fatal(err)
	}
	if sec, err = totp.NewSecret(); err != nil {
		t.Fatal(err)
	}
	hashFile, secFile := filepath.Join(dir, "hash"), filepath.Join(dir, "totp")
	tokenFile = filepath.Join(dir, "token")
	for p, v := range map[string]string{hashFile: h.String(), secFile: totp.EncodeSecret(sec), tokenFile: tWebToken} {
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return fmt.Sprintf(`
[web]
listen = "127.0.0.1:%d"
[web.tls]
builtin = true
[[web.client]]
name = "panel"
role = "admin"
token_file = %q
[web.admin]
emergency_user = %q
emergency_password_hash_file = %q
emergency_totp_secret_file = %q
`, webPort, tokenFile, tRescueUser, hashFile, secFile), tokenFile, sec
}

func newWebBench(t *testing.T, extra string) *webBench {
	t.Helper()
	webPort, apiPort := freePort(t), freePort(t)
	text, tokenFile, sec := webTOML(t, webPort)
	b := &webBench{dc: testdir.StartFixture(t), caDir: filepath.Join(t.TempDir(), "ca"), tokenFile: tokenFile, secret: sec,
		clk: &webClock{t: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}, logs: &safeBuffer{}}
	b.web, b.api = fmt.Sprintf("https://127.0.0.1:%d", webPort), fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	b.path, _, _ = daemonConfig(t, b.dc, b.caDir, fmt.Sprintf(`
[api]
enabled = true
listen = "127.0.0.1:%d"
rate_limit_rps = 0
[[api.token]]
name = "ops"
data_location = "own"
token = %q
scopes = ["locks:read"]
`, apiPort, tWebAPIToken)+text+extra)
	return b
}

// webRun is one run of serve() on a webBench.
type webRun struct {
	b      *webBench
	sigs   chan os.Signal
	client *http.Client
	stop   func()
	// cookies are the cookies of the console a 2FA code replaced, with the
	// new ones: the calls of a test go on like a browser.
	cookies map[string]string
}

func (b *webBench) start(t *testing.T) *webRun {
	t.Helper()
	r := &webRun{b: b, sigs: make(chan os.Signal)}
	opts := daemonOptions{LogOut: b.logs, EventsOut: b.logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test", WebNow: b.clk.now}
	var (
		cancel context.CancelFunc
		done   chan int
	)
	// The ports of a bench are fixed, so a restart binds them again. While
	// the daemon is down the kernel may lend one of them to a connection
	// of another test process for a moment: the start is repeated until
	// the port is free again. Any other early exit fails the test at once.
	for attempt := 0; ; attempt++ {
		ctx, stop := context.WithCancel(context.Background())
		exit := make(chan int, 1)
		stdout := &safeBuffer{}
		seen := len(b.logs.String())
		go func() { exit <- serve(ctx, b.path, true, opts, r.sigs, stdout) }()
		waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") || len(exit) > 0 })
		if len(exit) == 0 {
			cancel, done = stop, exit
			break
		}
		stop()
		if attempt >= 40 || !strings.Contains(b.logs.String()[seen:], "address already in use") {
			t.Fatalf("serve exited early:\n%s", b.logs.String())
		}
		time.Sleep(250 * time.Millisecond)
	}
	var once sync.Once
	r.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("serve did not stop")
			}
		})
	}
	t.Cleanup(r.stop)
	pem, err := os.ReadFile(filepath.Join(b.caDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	r.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	t.Cleanup(r.client.CloseIdleConnections)
	return r
}

type webCall struct {
	token, session, csrf, addr string
	// agent is what the web container says of the browser.
	agent string
	body  any
	// proxied marks addr as the one of a reverse proxy.
	proxied bool
	// egress is what the web container says of its limit.
	egress string
}

func (r *webRun) call(t *testing.T, method, path string, c webCall) (int, []byte) {
	t.Helper()
	var body io.Reader
	if c.body != nil {
		raw, err := json.Marshal(c.body)
		if err != nil {
			t.Fatal(err)
		}
		body = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(context.Background(), method, r.b.web+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if c.token == "" {
		c.token = tWebToken
	}
	if c.addr == "" {
		c.addr = tBrowserAddr
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set(webapi.HeaderClientAddr, c.addr)
	if c.proxied {
		req.Header.Set(webapi.HeaderClientProxy, "1")
	}
	if c.egress != "" {
		req.Header.Set(webapi.HeaderEgress, c.egress)
	}
	if c.session != "" {
		for next := r.cookies[c.session]; next != ""; next = r.cookies[c.session] {
			c.session = next
		}
		req.Header.Set(webapi.HeaderSession, c.session)
	}
	if c.csrf != "" {
		req.Header.Set(webapi.HeaderCSRF, c.csrf)
	}
	if c.agent != "" {
		req.Header.Set(webapi.HeaderClientAgent, c.agent)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if next := resp.Header.Get(webapi.HeaderSession); next != "" {
		if r.cookies == nil {
			r.cookies = map[string]string{}
		}
		r.cookies[c.session] = next
	}
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// login signs the emergency administrator in with a fresh 2FA code.
func (r *webRun) login(t *testing.T, password, addr string) (int, webapi.Login) {
	t.Helper()
	r.b.clk.add(totp.Period)
	code := totp.Code(r.b.secret, totp.Step(r.b.clk.now()))
	status, raw := r.call(t, http.MethodPost, "/v1/web/admin/login", webCall{addr: addr,
		body: webapi.LoginRequest{Kind: webapi.KindEmergency, Username: tRescueUser, Password: password, Code: code, Key: consoleKey.text}})
	var l webapi.Login
	if status == http.StatusOK {
		if err := json.Unmarshal(raw, &l); err != nil {
			t.Fatalf("login answer %q: %v", raw, err)
		}
	}
	return status, l
}

// ldapLocks is GET /v1/locks: the locks the LDAP side applies.
func (b *webBench) ldapLocks(t *testing.T) string {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, b.api+"/v1/locks", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tWebAPIToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("locks: %d %s", resp.StatusCode, raw)
	}
	return strings.TrimSpace(string(raw))
}

// noWebSecrets fails when the log or the events carry a secret of the
// web API.
func (b *webBench) noWebSecrets(t *testing.T, more ...string) {
	t.Helper()
	logs := b.logs.String()
	for _, s := range append([]string{tWebToken, tWebToken2, tRescuePass, totp.EncodeSecret(b.secret)}, more...) {
		if s != "" && strings.Contains(logs, s) {
			t.Fatalf("a secret of the web API is in the log or the events")
		}
	}
}

// TestWeb_EmergencyLogin_NoStoreNoUpstream is TESTING.md 86 for the
// emergency administrator: proxy mode, no [store], the upstream stopped.
// The session then works, state-changing calls need its CSRF token, and
// the store is never opened.
func TestWeb_EmergencyLogin_NoStoreNoUpstream(t *testing.T) {
	opened := 0
	orig := openStore
	openStore = func(dir string) (*store.Store, error) {
		opened++
		return orig(dir)
	}
	t.Cleanup(func() { openStore = orig })
	b := newWebBench(t, "")
	r := b.start(t)
	b.dc.Stop()
	waitFor(t, func() bool { return !b.dc.Alive() })

	status, raw := r.call(t, http.MethodGet, "/v1/web/admin/info", webCall{})
	var info webapi.AdminInfo
	if err := json.Unmarshal(raw, &info); status != http.StatusOK || err != nil || info.Password != webapi.PasswordDirectory || len(info.Kinds) != 1 || info.Kinds[0] != webapi.KindEmergency {
		t.Fatalf("info: %d %s", status, raw)
	}
	if status, _ := r.login(t, tRescuePass+"x", ""); status != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", status)
	}
	status, l := r.login(t, tRescuePass, "")
	if status != http.StatusOK || l.Account != tRescueUser || l.Kind != webapi.KindEmergency || l.Role != config.RoleAdmin || l.Session == "" || l.CSRF == "" {
		t.Fatalf("emergency sign-in without store and upstream: %d %+v", status, l.SessionInfo)
	}
	if status, raw := r.call(t, http.MethodGet, "/v1/web/admin/session", webCall{session: l.Session}); status != http.StatusOK || !strings.Contains(string(raw), `"account":"rescue"`) {
		t.Fatalf("session: %d %s", status, raw)
	}
	// The same call from a client without the token, and a state change
	// without the CSRF token of the session.
	if status, _ := r.call(t, http.MethodGet, "/v1/web/admin/session", webCall{session: l.Session, token: tWebToken2}); status != http.StatusUnauthorized {
		t.Errorf("unknown client token: %d", status)
	}
	if status, raw := r.call(t, http.MethodPost, "/v1/web/admin/logout", webCall{session: l.Session}); status != http.StatusForbidden || !strings.Contains(string(raw), "csrf_failed") {
		t.Errorf("logout without CSRF token: %d %s", status, raw)
	}
	if status, _ := r.call(t, http.MethodPost, "/v1/web/admin/logout", webCall{session: l.Session, csrf: l.CSRF}); status != http.StatusNoContent {
		t.Errorf("logout: %d", status)
	}
	if status, _ := r.call(t, http.MethodGet, "/v1/web/admin/session", webCall{session: l.Session}); status != http.StatusUnauthorized {
		t.Errorf("session after logout: %d", status)
	}
	if opened != 0 {
		t.Errorf("[web] in proxy mode opened the store %d times", opened)
	}
	// The events reach the log after the answers (the queue of the sink).
	for _, want := range []string{`"event":"web_login_ok"`, `"event":"web_login_fail"`, `"client_ip":"` + tBrowserAddr + `"`} {
		eventually(t, "the log has "+want, func() bool { return strings.Contains(b.logs.String(), want) })
	}
	b.noWebSecrets(t, l.Session, l.CSRF)
}

// TestWeb_PlainHTTPRefused: the web listener speaks TLS only.
func TestWeb_PlainHTTPRefused(t *testing.T) {
	b := newWebBench(t, "")
	b.start(t)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, strings.Replace(b.web, "https://", "http://", 1)+"/v1/web/admin/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tWebToken)
	req.Header.Set(webapi.HeaderClientAddr, tBrowserAddr)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err == nil {
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusOK || strings.Contains(string(raw), `"mode"`) {
			t.Fatalf("the web API answered over plain HTTP: %d %s", resp.StatusCode, raw)
		}
	}
}

// TestWeb_CountersSurviveRestart is TESTING.md 88: the lock set by failed
// sign-ins to the panel is still there after a restart of the daemon,
// and it creates no lock for LDAP.
func TestWeb_CountersSurviveRestart(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	b := newWebBench(t, k.fileTOML())
	r := b.start(t)
	limit := config.Default().Ratelimit.Account.MaxFailures
	// The browser address is the one the LDAP client of this test has.
	const addr = "127.0.0.1"
	for i := 0; i < limit; i++ {
		if status, _ := r.login(t, "wrong-password", addr); status != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i, status)
		}
	}
	if status, _ := r.login(t, tRescuePass, addr); status != http.StatusUnauthorized {
		t.Fatalf("locked account signed in: %d", status)
	}
	if locks := b.ldapLocks(t); locks != "[]" {
		t.Fatalf("failed web sign-ins created LDAP locks: %s", locks)
	}
	if !strings.Contains(b.logs.String(), `"event":"web_blocked"`) {
		t.Fatal("no web_blocked event")
	}
	r.stop()

	r = b.start(t)
	if status, _ := r.login(t, tRescuePass, "203.0.113.9"); status != http.StatusUnauthorized {
		t.Fatalf("the lock did not survive the restart: %d", status)
	}
	if locks := b.ldapLocks(t); locks != "[]" {
		t.Fatalf("LDAP locks after the restart: %s", locks)
	}
	// LDAP from the address that failed on the web still works.
	run := &running{ldapsAddr: ldapsAddrOf(t, b.path), caDir: b.caDir}
	c := run.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("LDAP bind after failed web sign-ins: %v", err)
	}
	// The lock ends by itself, restart or not.
	b.clk.add(config.Default().Ratelimit.Account.LockDuration.D())
	if status, _ := r.login(t, tRescuePass, addr); status != http.StatusOK {
		t.Fatalf("after the lock: %d", status)
	}
	b.noWebSecrets(t)
}

// ldapsAddrOf reads the listen address of [profile.app] from a test
// configuration.
func ldapsAddrOf(t *testing.T, path string) string {
	t.Helper()
	cfg, err := config.LoadFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Profiles["app"].Listen[0]
}

// TestWebBench_RestartWhilePortBusy: a restart of the bench waits for a
// port that something else holds for a moment, instead of failing the
// test that restarts the daemon.
func TestWebBench_RestartWhilePortBusy(t *testing.T) {
	b := newWebBench(t, "")
	r := b.start(t)
	r.stop()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", ldapsAddrOf(t, b.path))
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(600 * time.Millisecond)
		_ = ln.Close()
		close(released)
	}()
	r = b.start(t)
	select {
	case <-released:
	default:
		t.Fatal("the daemon started while its port was held")
	}
	if status, _ := r.login(t, tRescuePass, ""); status != http.StatusOK {
		t.Fatalf("sign-in after the restart: %d", status)
	}
}

// TestWeb_Reload: a reload replaces the client token and keeps the
// sessions; a changed emergency administrator ends its sessions.
func TestWeb_Reload(t *testing.T) {
	b := newWebBench(t, "")
	r := b.start(t)
	status, l := r.login(t, tRescuePass, "")
	if status != http.StatusOK {
		t.Fatalf("sign-in: %d", status)
	}
	reload := func() {
		t.Helper()
		n := strings.Count(b.logs.String(), `"event":"config_reload"`)
		r.sigs <- syscall.SIGHUP
		waitFor(t, func() bool { return strings.Count(b.logs.String(), `"event":"config_reload"`) > n })
	}
	if err := os.WriteFile(b.tokenFile, []byte(tWebToken2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload()
	if status, _ := r.call(t, http.MethodGet, "/v1/web/admin/session", webCall{session: l.Session}); status != http.StatusUnauthorized {
		t.Fatalf("the replaced client token still works: %d", status)
	}
	if status, _ := r.call(t, http.MethodGet, "/v1/web/admin/session", webCall{session: l.Session, token: tWebToken2}); status != http.StatusOK {
		t.Fatalf("the session did not survive the reload: %d", status)
	}
	// Another name of the emergency administrator: its sessions end.
	body, err := os.ReadFile(b.path)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(string(body), `emergency_user = "rescue"`, `emergency_user = "rescue2"`, 1)
	if next == string(body) {
		t.Fatal("configuration not changed")
	}
	if err := os.WriteFile(b.path, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	reload()
	if status, _ := r.call(t, http.MethodGet, "/v1/web/admin/session", webCall{session: l.Session, token: tWebToken2}); status != http.StatusUnauthorized {
		t.Fatalf("the session of the replaced emergency administrator still works: %d", status)
	}
	b.noWebSecrets(t, l.Session, l.CSRF)
}
