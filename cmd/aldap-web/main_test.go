package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/webtest"
)

// Example token of the tests, never a real one.
const testToken = "example-token-0123456789abcdef-0123456789abcdef"

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

func runCmd(args []string, environ []string) (code int, stdout, stderr string) {
	var out, errb output
	code = run(context.Background(), args, environ, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRun_Commands(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"no command", nil, 2, "", "Usage: aldap-web"},
		{"help", []string{"help"}, 0, "Usage: aldap-web", ""},
		{"--help", []string{"--help"}, 0, "healthcheck", ""},
		{"version", []string{"version"}, 0, "aldap-web dev (commit none", ""},
		{"unknown", []string{"serve"}, 2, "", `unknown command "serve"`},
		{"portal without a configuration", []string{"portal"}, 2, "", "core_url: is required"},
		{"portal, extra argument", []string{"portal", "now"}, 2, "", `unexpected argument "now"`},
		{"admin without a configuration", []string{"admin"}, 2, "", "core_url: is required"},
		{"admin, unknown flag", []string{"admin", "--debug"}, 2, "", "flag provided but not defined"},
		{"admin, extra argument", []string{"admin", "now"}, 2, "", `unexpected argument "now"`},
		{"admin, missing file", []string{"admin", "--config", "/nonexistent/web.toml"}, 2, "", "read the configuration"},
		{"healthcheck without a configuration", []string{"healthcheck"}, 2, "", "configuration"},
	}
	for _, tc := range cases {
		code, stdout, stderr := runCmd(tc.args, []string{"HOME=/nonexistent"})
		if code != tc.code || !strings.Contains(stdout, tc.stdout) || !strings.Contains(stderr, tc.stderr) {
			t.Errorf("%s: code %d\nstdout: %s\nstderr: %s", tc.name, code, stdout, stderr)
		}
		if (tc.stdout == "") != (stdout == "") {
			t.Errorf("%s: stdout %q", tc.name, stdout)
		}
	}
}

// fakeCore answers the calls the panel and the user page make at start
// and on the sign-in page, and records the tokens it was sent.
func fakeCore(t *testing.T) (url string, ca string, tokens func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/web/admin/info":
			_, _ = io.WriteString(w, `{"password":"console","kinds":["emergency","directory"]}`)
		case "/v1/web/portal/info":
			_, _ = io.WriteString(w, `{"org_name":"Example Org","policy":{"min_length":15,"max_length":128},"generator":{"kind":"words","words":4,"length":20}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"no such route","code":"not_found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	ca = filepath.Join(t.TempDir(), "core-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, ca, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// instance is a running `aldap-web admin` or `aldap-web portal`.
type instance struct {
	config string
	port   string
	stderr *output
	done   chan int
	stop   context.CancelFunc
}

// start writes a configuration and runs the admin command until the
// health check passes.
func start(t *testing.T, extra string, ownTLS bool) *instance {
	t.Helper()
	return startRole(t, "admin", extra, ownTLS)
}

// startRole does the same for one of the two roles.
func startRole(t *testing.T, role, extra string, ownTLS bool) *instance {
	t.Helper()
	coreURL, ca, _ := fakeCore(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := &instance{config: filepath.Join(dir, "web.toml"), port: freePort(t), stderr: &output{}, done: make(chan int, 1)}
	body := fmt.Sprintf("core_url = %q\ncore_ca_file = %q\ntoken_file = %q\nlisten = \"127.0.0.1:%s\"\nallowed_hosts = [\"admin.example.org\"]\nbase_url = \"https://admin.example.org\"\n%s\n",
		coreURL, ca, tokenFile, in.port, extra)
	if ownTLS {
		cert, key := webtest.Certificate(t, "admin.example.org")
		body += fmt.Sprintf("[tls]\ncert = %q\nkey = %q\n", cert, key)
	}
	if err := os.WriteFile(in.config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	in.stop = cancel
	go func() { in.done <- run(ctx, []string{role, "--config", in.config}, nil, io.Discard, in.stderr) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-in.done:
		case <-time.After(15 * time.Second):
			t.Error("the server did not stop")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, _, stderr := runCmd([]string{"healthcheck", "--config", in.config}, nil)
		if code == 0 {
			return in
		}
		select {
		case c := <-in.done:
			in.done <- c
			t.Fatalf("the server stopped with code %d:\n%s", c, in.stderr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the health check never passed: %s\n%s", stderr, in.stderr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestAdmin_ServesAndStops(t *testing.T) {
	t.Parallel()
	in := start(t, "", true)
	cert, err := os.ReadFile(strings.Trim(configValue(t, in.config, "cert"), `"`))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "admin.example.org", MinVersion: tls.VersionTLS12}}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:"+in.port+"/sign-in", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "admin.example.org"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `name="password"`) || !strings.Contains(string(body), "Admin console password") || strings.Contains(string(body), "vault") {
		t.Fatalf("sign-in page: %d\n%.300s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Security-Policy") != web.ConsoleContentSecurityPolicy || resp.Header.Get("Strict-Transport-Security") != "max-age=31536000; includeSubDomains" {
		t.Fatalf("headers: %v", resp.Header)
	}
	// The health check is not for the outside: another Host gets nothing.
	req.Host = "evil.example.org"
	if resp, err := client.Do(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("foreign Host: %d", resp.StatusCode)
		}
	}
	in.stop()
	select {
	case code := <-in.done:
		in.done <- code
		if code != 0 {
			t.Fatalf("exit code %d:\n%s", code, in.stderr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}
	if code, _, _ := runCmd([]string{"healthcheck", "--config", in.config}, nil); code != 1 {
		t.Fatalf("health check of a stopped server: code %d", code)
	}
	logs := in.stderr.String()
	for _, want := range []string{"administrator panel started", "administrator panel stopped", `"tls":true`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %q:\n%s", want, logs)
		}
	}
	refused := ""
	for line := range strings.Lines(logs) {
		if strings.Contains(line, "Host outside allowed_hosts") {
			refused = line
		}
	}
	if refused == "" || strings.Contains(refused, "client") || strings.Contains(refused, "127.0.0.1") {
		t.Errorf("the log names the address of a client, or not the refusal (SPEC §47.6): %q", refused)
	}
	if strings.Contains(logs, "hsts_include_subdomains") {
		t.Errorf("a warning about the default:\n%s", logs)
	}
	if strings.Contains(logs, testToken) {
		t.Fatalf("the log holds the token:\n%s", logs)
	}
}

// TestSubdomainsOff: with hsts_include_subdomains = false both roles leave
// the names below that of the page alone and say so in the log at the start
// (TESTING.md 469).
func TestSubdomainsOff(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"admin", "portal"} {
		in := startRole(t, role, "hsts_include_subdomains = false", true)
		cert, err := os.ReadFile(strings.Trim(configValue(t, in.config, "cert"), `"`))
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(cert)
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "admin.example.org", MinVersion: tls.VersionTLS12}}}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:"+in.port+"/sign-in", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "admin.example.org"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Strict-Transport-Security"); resp.StatusCode != http.StatusOK || got != "max-age=31536000" {
			t.Errorf("%s: %d, %q", role, resp.StatusCode, got)
		}
		if logs := in.stderr.String(); strings.Count(logs, `"level":"WARN","msg":"hsts_include_subdomains is off`) != 1 {
			t.Errorf("%s: no warning at the start:\n%s", role, logs)
		}
	}
}

// TestTrustedNetworkWarned: the start warns about a network in
// trusted_proxies and not about single addresses (TESTING.md 506).
func TestTrustedNetworkWarned(t *testing.T) {
	t.Parallel()
	in := startRole(t, "portal", `trusted_proxies = ["192.0.2.10", "198.51.100.0/24", "2001:db8::1"]`, true)
	logs := in.stderr.String()
	if n := strings.Count(logs, `"level":"WARN","msg":"trusted_proxies holds a network`); n != 1 || !strings.Contains(logs, `"network":"198.51.100.0/24"`) {
		t.Errorf("%d warnings:\n%s", n, logs)
	}
}

// TestPortal_ServesAndStops: the same binary serves the user page.
func TestPortal_ServesAndStops(t *testing.T) {
	t.Parallel()
	in := startRole(t, "portal", "", true)
	cert, err := os.ReadFile(strings.Trim(configValue(t, in.config, "cert"), `"`))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "admin.example.org", MinVersion: tls.VersionTLS12}}}
	for target, want := range map[string]string{"/sign-in": `name="password"`, "/set-password": `name="code"`} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:"+in.port+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "admin.example.org"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) || !strings.Contains(string(body), "Example Org") {
			t.Fatalf("%s: %d\n%.300s", target, resp.StatusCode, body)
		}
		if resp.Header.Get("Content-Security-Policy") != web.ContentSecurityPolicy || resp.Header.Get("Strict-Transport-Security") != "max-age=31536000; includeSubDomains" {
			t.Fatalf("headers: %v", resp.Header)
		}
		for _, ck := range resp.Cookies() {
			if !strings.HasPrefix(ck.Name, "__Host-aldap-portal-") {
				t.Errorf("cookie %s", ck.Name)
			}
		}
	}
	in.stop()
	select {
	case code := <-in.done:
		in.done <- code
		if code != 0 {
			t.Fatalf("exit code %d:\n%s", code, in.stderr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}
	logs := in.stderr.String()
	for _, want := range []string{"user page started", "user page stopped", `"tls":true`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, testToken) || strings.Contains(logs, "does not answer") {
		t.Fatalf("the log holds the token, or the core was not reached:\n%s", logs)
	}
}

func configValue(t *testing.T, path, key string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, " = "); ok && k == key {
			return v
		}
	}
	t.Fatalf("no key %s", key)
	return ""
}

// TestHealthcheck_Modes: the health check works behind a proxy without
// an own certificate and with the PROXY protocol.
func TestHealthcheck_Modes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		extra  string
		ownTLS bool
	}{
		"behind a proxy":            {`trusted_proxies = ["192.0.2.10"]`, false},
		"PROXY protocol":            {"trusted_proxies = [\"127.0.0.1\"]\nproxy_protocol = true", false},
		"PROXY protocol with TLS":   {"trusted_proxies = [\"127.0.0.0/8\"]\nproxy_protocol = true", true},
		"PROXY protocol, other net": {"trusted_proxies = [\"192.0.2.10\"]\nproxy_protocol = true", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := start(t, tc.extra, tc.ownTLS)
			// The variables win over the file: a wrong port fails the check.
			code, _, stderr := runCmd([]string{"healthcheck"}, []string{"ALDAP_WEB_CONFIG=" + in.config, "ALDAP_WEB_LISTEN=127.0.0.1:1"})
			if code != 1 || !strings.Contains(stderr, "aldap-web healthcheck:") {
				t.Fatalf("wrong port: code %d, %s", code, stderr)
			}
		})
	}
}

// TestHealthcheck_OwnCertificate is TESTING.md 402: the name to check
// comes from the certificate of the server, not from base_url, and the
// server must present exactly that certificate.
func TestHealthcheck_OwnCertificate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		host  string // of the certificate the server presents
		check string // of another certificate the health check reads; "" = the same file
		want  string // of the error; "" = passes
	}{
		"name of the container": {"aldap-web", "", ""},
		"IP address only":       {"192.0.2.10", "", ""},
		"IPv6 address only":     {"2001:db8::10", "", ""},
		"wildcard":              {"*.internal.example.org", "", ""},
		"another certificate":   {"aldap-web", "aldap-web", "certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cert, key := webtest.Certificate(t, tc.host)
			pair, err := tls.LoadX509KeyPair(cert, key)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.StartTLS()
			t.Cleanup(srv.Close)
			if tc.check != "" {
				cert, _ = webtest.Certificate(t, tc.check)
			}
			cfg := web.Config{Listen: srv.Listener.Addr().String(), BaseURL: "https://admin.example.org"}
			cfg.TLS.Cert, cfg.TLS.Key = cert, key
			err = healthcheck(context.Background(), cfg)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("health check: %v", err)
			}
		})
	}
}

// ownCertificate compares the certificate itself: one of the same name
// signed by a certificate in the same file is another one.
func TestOwnCertificate(t *testing.T) {
	t.Parallel()
	first, _ := webtest.Certificate(t, "aldap-web")
	second, _ := webtest.Certificate(t, "ca.example.org")
	a, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tc, err := ownCertificate(write("chain.pem", append(slices.Clone(a), b...)))
	if err != nil {
		t.Fatal(err)
	}
	if tc.InsecureSkipVerify || tc.ServerName != "aldap-web" {
		t.Fatalf("configuration: %+v", tc)
	}
	peer := func(pemData []byte) tls.ConnectionState {
		block, _ := pem.Decode(pemData)
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
	}
	if err := tc.VerifyConnection(peer(a)); err != nil {
		t.Errorf("own certificate: %v", err)
	}
	if err := tc.VerifyConnection(peer(b)); err == nil {
		t.Error("the second certificate of the file passed as the own one")
	}
	if err := tc.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Error("no certificate passed")
	}
	for name, data := range map[string][]byte{
		"empty": nil, "text": []byte("no certificate"),
		"damaged": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
	} {
		if _, err := ownCertificate(write(name, data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ownCertificate(filepath.Join(dir, "absent")); err == nil {
		t.Error("absent file: accepted")
	}
}

func TestAdmin_StartFailures(t *testing.T) {
	t.Parallel()
	coreURL, ca, _ := fakeCore(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	token := write("token", testToken)
	short := write("short", "short-token")
	notPEM := write("ca.txt", "not a certificate")
	base := func(tokenFile, caFile, listen string) []string {
		return []string{
			"ALDAP_WEB_CORE_URL=" + coreURL, "ALDAP_WEB_CORE_CA_FILE=" + caFile, "ALDAP_WEB_TOKEN_FILE=" + tokenFile,
			"ALDAP_WEB_LISTEN=" + listen, "ALDAP_WEB_ALLOWED_HOSTS=admin.example.org", "ALDAP_WEB_BASE_URL=https://admin.example.org",
			"ALDAP_WEB_TRUSTED_PROXIES=192.0.2.10",
		}
	}
	busy, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cases := []struct {
		name    string
		environ []string
		want    string
	}{
		{"no token file", base(filepath.Join(dir, "absent"), ca, "127.0.0.1:0"), "token of the web client not read"},
		{"short token", base(short, ca, "127.0.0.1:0"), "token of the web client is too short"},
		{"no CA file", base(token, filepath.Join(dir, "absent.pem"), "127.0.0.1:0"), "core_ca_file not read"},
		{"CA is not a certificate", base(token, notPEM, "127.0.0.1:0"), "client of the core not created"},
		{"port in use", base(token, ca, busy.Addr().String()), "listener not opened"},
	}
	for _, tc := range cases {
		code, _, stderr := runCmd([]string{"admin"}, tc.environ)
		if code != 1 || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: code %d\n%s", tc.name, code, stderr)
		}
		if strings.Contains(stderr, testToken) || strings.Contains(stderr, "short-token") {
			t.Errorf("%s: the output holds a token:\n%s", tc.name, stderr)
		}
	}
	// A token in a variable is refused with a hint, and not repeated.
	code, _, stderr := runCmd([]string{"admin"}, append(base(token, ca, "127.0.0.1:0"), "ALDAP_WEB_TOKEN="+testToken))
	if code != 2 || !strings.Contains(stderr, "ALDAP_WEB_TOKEN_FILE") || strings.Contains(stderr, testToken) {
		t.Errorf("token in a variable: code %d\n%s", code, stderr)
	}
}

// TestAdmin_TokenOnlyToCore: the token goes to the core, directly, and
// never to the log.
func TestAdmin_TokenOnlyToCore(t *testing.T) {
	t.Parallel()
	coreURL, ca, tokens := fakeCore(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(testToken), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var stderr output
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"admin"}, []string{
			"ALDAP_WEB_CORE_URL=" + coreURL, "ALDAP_WEB_CORE_CA_FILE=" + ca, "ALDAP_WEB_TOKEN_FILE=" + tokenFile,
			"ALDAP_WEB_LISTEN=127.0.0.1:0", "ALDAP_WEB_ALLOWED_HOSTS=admin.example.org", "ALDAP_WEB_BASE_URL=https://admin.example.org",
			"ALDAP_WEB_TRUSTED_PROXIES=192.0.2.10",
			// A proxy of the environment must not see the calls of the core.
			"HTTPS_PROXY=http://127.0.0.1:1",
		}, io.Discard, &stderr)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(stderr.String(), "administrator panel started") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit code %d:\n%s", code, &stderr)
	}
	got := tokens()
	if len(got) != 1 || got[0] != "Bearer "+testToken {
		t.Fatalf("the core saw %d calls", len(got))
	}
	if strings.Contains(stderr.String(), "does not answer yet") || strings.Contains(stderr.String(), testToken) {
		t.Fatalf("log:\n%s", &stderr)
	}
}

// TestWebBinary_NoCorePackages: the web container links neither the
// store, nor the keys, nor the directory code: everything goes through
// the API of the core (hard rule 11). The list holds every package of the
// project the binary links, also those linked through another one;
// internal/licenses holds the license texts and imports nothing of the
// project.
func TestWebBinary_NoCorePackages(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	allowed := map[string]bool{
		"aldap/cmd/aldap-web": true, "aldap/internal/secret": true, "aldap/internal/web": true,
		"aldap/internal/web/admin": true, "aldap/internal/web/core": true, "aldap/internal/web/portal": true,
		"aldap/internal/web/ui": true, "aldap/internal/licenses": true, "aldap/internal/useragent": true,
		"aldap/internal/ciphers": true, "aldap/internal/egress": true, "aldap/internal/applog": true,
		"aldap/internal/country": true,
	}
	n := 0
	for _, pkg := range strings.Fields(string(out)) {
		if !strings.HasPrefix(pkg, "aldap/") {
			continue
		}
		n++
		if !allowed[pkg] {
			t.Errorf("aldap-web links %s", pkg)
		}
	}
	if n != len(allowed) {
		t.Errorf("%d packages of the project are linked, want %d", n, len(allowed))
	}
}
