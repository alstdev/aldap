package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/applog"
	"aldap/internal/web/webtest"
)

const (
	baseOrigin = "https://admin.example.org"
	browser    = "203.0.113.7:40000"
	proxyPeer  = "192.0.2.10:55000"
)

// seen is what the application behind the server saw.
type seen struct {
	mu     sync.Mutex
	client netip.Addr
	proxy  bool
	body   string
	err    error
	hits   int
}

func (s *seen) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hits++
	s.client, s.proxy = ClientAddr(r), ClientIsProxy(r)
	b, err := io.ReadAll(r.Body)
	s.body, s.err = string(b), err
	if r.URL.Path == "/panic" {
		empty := make([]int, 0, 1)
		s.hits += empty[len(r.URL.Path)] // a runtime error, as a bug would cause
	}
	if r.URL.Path == "/panic-value" {
		panic("secret-value-in-panic")
	}
	w.WriteHeader(http.StatusOK)
}

type testServer struct {
	*Server
	app  *seen
	logs *strings.Builder
}

func newTestServer(t *testing.T, edit func(c *Config)) *testServer {
	t.Helper()
	cfg := validConfig()
	if edit != nil {
		edit(&cfg)
	}
	ts := &testServer{app: &seen{}, logs: &strings.Builder{}}
	srv, err := NewServer(Options{Config: cfg, App: ts.app, Logger: slog.New(slog.NewTextHandler(ts.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts.Server = srv
	return ts
}

func behindProxy(c *Config) {
	c.TLS = TLS{}
	c.TrustedProxies = []string{"192.0.2.10", "198.51.100.0/24"}
}

type request struct {
	method, target, remote, host string
	header                       map[string]string
	body                         string
}

func (ts *testServer) do(q request) *httptest.ResponseRecorder {
	if q.method == "" {
		q.method = http.MethodGet
	}
	if q.target == "" {
		q.target = "/"
	}
	if q.remote == "" {
		q.remote = browser
	}
	var body io.Reader
	if q.body != "" {
		body = strings.NewReader(q.body)
	}
	r := httptest.NewRequestWithContext(context.Background(), q.method, baseOrigin+q.target, body)
	r.RemoteAddr = q.remote
	if q.host != "" {
		r.Host = q.host
	}
	for k, v := range q.header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	ts.Handler().ServeHTTP(w, r)
	return w
}

// The rule about HTTPS for the name of the request alone, and with every
// name below it (TESTING.md 469).
const (
	ruleHost  = "max-age=31536000"
	ruleBelow = "max-age=31536000; includeSubDomains"
)

func checkHeaders(t *testing.T, h http.Header, hsts string) {
	t.Helper()
	want := map[string]string{
		"Strict-Transport-Security":  hsts,
		"Content-Security-Policy":    "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
		"Referrer-Policy":            "same-origin",
		"X-Content-Type-Options":     "nosniff",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Cache-Control":              "no-store",
	}
	for name, value := range want {
		if got := h.Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
	webtest.CheckForbidden(t, "server", "", h)
}

// TestHandler_HeadersOnEveryAnswer checks the headers of SPEC §20.3 on
// served pages and on every kind of refusal.
//
// It is TESTING.md 469 too: the rule about HTTPS covers the names below
// that of the page, unless the setting is off; a name outside
// allowed_hosts gets a rule for itself alone, and preload is never sent.
func TestHandler_HeadersOnEveryAnswer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		q    request
		want int
		hsts string
	}{
		{"page", request{}, http.StatusOK, ruleBelow},
		{"another name of the page", request{host: "www.example.org"}, http.StatusPermanentRedirect, ruleBelow},
		{"wrong host", request{host: "evil.example.org"}, http.StatusBadRequest, ruleHost},
		{"the name above the page", request{host: "example.org"}, http.StatusBadRequest, ruleHost},
		{"method", request{method: http.MethodPut}, http.StatusMethodNotAllowed, ruleBelow},
		{"foreign form", request{method: http.MethodPost, header: map[string]string{"Origin": "https://evil.example.org"}}, http.StatusForbidden, ruleBelow},
		{"health from outside", request{target: HealthPath}, http.StatusNotFound, ruleBelow},
		{"panic", request{target: "/panic"}, http.StatusInternalServerError, ruleBelow},
	}
	for _, on := range []bool{true, false} {
		ts := newTestServer(t, func(c *Config) {
			c.AllowedHosts, c.HSTSSubdomains = append(c.AllowedHosts, "www.example.org"), on
		})
		for _, tc := range cases {
			w := ts.do(tc.q)
			if w.Code != tc.want {
				t.Errorf("%s: status %d, want %d", tc.name, w.Code, tc.want)
			}
			if !on {
				tc.hsts = ruleHost
			}
			checkHeaders(t, w.Header(), tc.hsts)
			if w.Body.Len() != 0 {
				t.Errorf("%s: the server wrote a text of its own: %q", tc.name, w.Body.String())
			}
		}
	}
}

// TestHandler_HeadersOnEveryConnection is TESTING.md 650 for what only a
// connection shows: a request for a tunnel, an older version of HTTP and an
// address of the browser that cannot be read get the same headers.
func TestHandler_HeadersOnEveryConnection(t *testing.T) {
	t.Parallel()
	l := startLive(t, func(c *Config) { behindProxy(c); c.TrustedProxies = []string{"127.0.0.1"} })
	const proxied = "Host: admin.example.org\r\nX-Forwarded-Proto: https\r\n"
	for _, tc := range []struct {
		name, line, more string
		want             int
	}{
		{"CONNECT to the page", "CONNECT admin.example.org:443 HTTP/1.1", "X-Forwarded-For: 198.51.100.7\r\n", http.StatusMethodNotAllowed},
		{"CONNECT to a path", "CONNECT / HTTP/1.1", "X-Forwarded-For: 198.51.100.7\r\n", http.StatusMethodNotAllowed},
		{"HTTP/1.0", "GET / HTTP/1.0", "X-Forwarded-For: 198.51.100.7\r\n", http.StatusOK},
		{"an address that is none", "GET / HTTP/1.1", "X-Forwarded-For: nobody\r\n", http.StatusBadRequest},
	} {
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", l.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, tc.line+"\r\n"+proxied+tc.more+"\r\n"); err != nil {
			t.Fatal(err)
		}
		answer, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if answer.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, answer.StatusCode, tc.want)
		}
		checkHeaders(t, answer.Header, ruleBelow)
		if err := errors.Join(answer.Body.Close(), conn.Close()); err != nil {
			t.Error(err)
		}
	}
}

// TestHandler_ConsolePolicy: the admin console lets its script call its
// own server and nothing else; the user page keeps the policy without
// connect-src, and a policy of another kind is refused (SPEC §20.3,
// §33.7).
func TestHandler_ConsolePolicy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		csp, want string
	}{
		"user page": {"", ContentSecurityPolicy},
		"console":   {ConsoleContentSecurityPolicy, ConsoleContentSecurityPolicy},
	} {
		srv, err := NewServer(Options{Config: validConfig(), App: &seen{}, CSP: tc.csp, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ts := &testServer{Server: srv, app: &seen{}, logs: &strings.Builder{}}
		for _, q := range []request{{}, {host: "evil.example.org"}, {method: http.MethodPut}} {
			if got := ts.do(q).Header().Get("Content-Security-Policy"); got != tc.want {
				t.Errorf("%s: %q", name, got)
			}
		}
	}
	if strings.Contains(ContentSecurityPolicy, "connect-src") {
		t.Error("the user page lets scripts call servers")
	}
	if !strings.Contains(ConsoleContentSecurityPolicy, "connect-src 'self';") || strings.Contains(ConsoleContentSecurityPolicy, "*") {
		t.Error("the admin panel policy is not limited to its own server")
	}
	for _, csp := range []string{"default-src *", ContentSecurityPolicy + "; connect-src *"} {
		if _, err := NewServer(Options{Config: validConfig(), App: &seen{}, CSP: csp}); err == nil {
			t.Errorf("policy %q accepted", csp)
		}
	}
}

func TestHandler_Host(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, func(c *Config) {
		c.AllowedHosts = []string{"admin.example.org", "panel.example.org", "192.0.2.4:8443"}
	})
	cases := []struct {
		host     string
		method   string
		want     int
		location string
	}{
		{"admin.example.org", http.MethodGet, http.StatusOK, ""},
		{"ADMIN.example.org", http.MethodGet, http.StatusOK, ""},
		{"admin.example.org:443", http.MethodGet, http.StatusOK, ""},
		{"panel.example.org", http.MethodGet, http.StatusPermanentRedirect, baseOrigin + "/users?q=a"},
		{"192.0.2.4:8443", http.MethodHead, http.StatusPermanentRedirect, baseOrigin + "/users?q=a"},
		{"panel.example.org", http.MethodPost, http.StatusBadRequest, ""},
		{"evil.example.org", http.MethodGet, http.StatusBadRequest, ""},
		{"admin.example.org:8443", http.MethodGet, http.StatusBadRequest, ""},
		{"admin.example.org.", http.MethodGet, http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		before := ts.app.hits
		w := ts.do(request{method: tc.method, target: "/users?q=a", host: tc.host, header: map[string]string{"Sec-Fetch-Site": "same-origin"}})
		if w.Code != tc.want || w.Header().Get("Location") != tc.location {
			t.Errorf("%s %s: %d %q, want %d %q", tc.method, tc.host, w.Code, w.Header().Get("Location"), tc.want, tc.location)
		}
		if served := ts.app.hits > before; served != (tc.want == http.StatusOK) {
			t.Errorf("%s %s: reached the pages = %v", tc.method, tc.host, served)
		}
	}
	if !strings.Contains(ts.logs.String(), "Host outside allowed_hosts") {
		t.Error("a refused Host is not logged")
	}
}

func TestHandler_Methods(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, nil)
	for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodTrace} {
		w := ts.do(request{method: m, header: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": baseOrigin}})
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD, POST" {
			t.Errorf("%s: %d Allow=%q", m, w.Code, w.Header().Get("Allow"))
		}
	}
	if ts.app.hits != 0 {
		t.Fatalf("%d requests reached the pages", ts.app.hits)
	}
}

// TestHandler_FormOrigin is the check that a form comes from a page of
// this site (SPEC §20.3).
func TestHandler_FormOrigin(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		origin, site string
		ok           bool
	}{
		{"own page that hides the referrer", "null", "same-origin", true},
		{"own page with Origin", baseOrigin, "same-origin", true},
		{"Origin alone", baseOrigin, "", true},
		{"Sec-Fetch-Site alone", "", "same-origin", true},
		{"no proof", "", "", false},
		{"null Origin alone", "null", "", false},
		{"another site", "https://evil.example.org", "cross-site", false},
		{"another site, forged Sec-Fetch-Site", "https://evil.example.org", "same-origin", false},
		{"sibling host", "null", "same-site", false},
		{"cross-site with null Origin", "null", "cross-site", false},
		{"typed address", "", "none", false},
		{"own Origin from another site", baseOrigin, "cross-site", false},
		{"http origin of the same host", "http://admin.example.org", "", false},
		{"origin with another port", baseOrigin + ":8443", "", false},
	}
	for _, tc := range cases {
		ts := newTestServer(t, nil)
		h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
		if tc.origin != "" {
			h["Origin"] = tc.origin
		}
		if tc.site != "" {
			h["Sec-Fetch-Site"] = tc.site
		}
		w := ts.do(request{method: http.MethodPost, target: "/sign-in", header: h, body: "a=1"})
		if ok := w.Code == http.StatusOK; ok != tc.ok {
			t.Errorf("%s: status %d, accepted=%v, want %v", tc.name, w.Code, ok, tc.ok)
		}
		if (ts.app.hits == 1) != tc.ok {
			t.Errorf("%s: the form reached the pages = %v", tc.name, ts.app.hits == 1)
		}
	}
}

func TestHandler_BodyLimit(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, nil)
	form := map[string]string{"Sec-Fetch-Site": "same-origin"}
	ts.do(request{method: http.MethodPost, header: form, body: strings.Repeat("a", MaxBodyBytes)})
	if ts.app.err != nil || len(ts.app.body) != MaxBodyBytes {
		t.Fatalf("a body of the limit: %d bytes, %v", len(ts.app.body), ts.app.err)
	}
	ts.do(request{method: http.MethodPost, header: form, body: strings.Repeat("a", MaxBodyBytes+1)})
	if ts.app.err == nil {
		t.Fatal("a body over the limit was read whole")
	}
}

// TestHandler_BodyLimits: a form named in BodyLimits takes a larger body;
// another path, another method and a lower limit keep MaxBodyBytes.
func TestHandler_BodyLimits(t *testing.T) {
	t.Parallel()
	const large = 4 * MaxBodyBytes
	app := &seen{}
	srv, err := NewServer(Options{Config: validConfig(), App: app, Logger: slog.New(slog.DiscardHandler),
		BodyLimits: map[string]int64{"POST /upload": large, "POST /small": 16}})
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{Server: srv, app: app}
	form := map[string]string{"Sec-Fetch-Site": "same-origin"}
	cases := []struct {
		name, target string
		size         int
		whole        bool
	}{
		{"named form at its limit", "/upload", large, true},
		{"named form over its limit", "/upload", large + 1, false},
		{"another form", "/other", MaxBodyBytes + 1, false},
		{"a path below it", "/upload/x", MaxBodyBytes + 1, false},
		{"a query does not change the path", "/upload?a=1", large, true},
		{"a lower limit is not taken", "/small", MaxBodyBytes, true},
	}
	for _, c := range cases {
		ts.do(request{method: http.MethodPost, target: c.target, header: form, body: strings.Repeat("a", c.size)})
		if whole := app.err == nil && len(app.body) == c.size; whole != c.whole {
			t.Errorf("%s: read whole %v (%d bytes, %v), want %v", c.name, whole, len(app.body), app.err, c.whole)
		}
	}
}

// TestHandler_ClientAddress checks who may name the address of the
// browser: only trusted_proxies.
func TestHandler_ClientAddress(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		remote string
		xff    string
		want   string // empty: 400
	}{
		{"direct", browser, "", "203.0.113.7"},
		{"direct with a forged header", browser, "198.51.100.200", "203.0.113.7"},
		{"proxy", proxyPeer, "203.0.113.50", "203.0.113.50"},
		{"proxy without a header", proxyPeer, "", "192.0.2.10"},
		{"client-supplied prefix", proxyPeer, "10.1.1.1, 203.0.113.50", "203.0.113.50"},
		{"two proxies", proxyPeer, "203.0.113.50, 198.51.100.9", "203.0.113.50"},
		{"only proxies", proxyPeer, "198.51.100.9", "198.51.100.9"},
		{"mapped address", proxyPeer, "::ffff:203.0.113.50", "203.0.113.50"},
		{"IPv6", proxyPeer, "2001:db8::5", "2001:db8::5"},
		{"garbage", proxyPeer, "203.0.113.50, unknown", ""},
		{"address with a port", proxyPeer, "203.0.113.50:1234", ""},
	}
	for _, tc := range cases {
		ts := newTestServer(t, func(c *Config) { c.TrustedProxies = []string{"192.0.2.10", "198.51.100.0/24"} })
		h := map[string]string{}
		if tc.xff != "" {
			h["X-Forwarded-For"] = tc.xff
		}
		w := ts.do(request{remote: tc.remote, header: h})
		if tc.want == "" {
			if w.Code != http.StatusBadRequest || ts.app.hits != 0 {
				t.Errorf("%s: %d, hits %d", tc.name, w.Code, ts.app.hits)
			}
			continue
		}
		if w.Code != http.StatusOK || ts.app.client.String() != tc.want {
			t.Errorf("%s: %d client %s, want %s", tc.name, w.Code, ts.app.client, tc.want)
		}
	}
}

// TestHandler_SilentProxy: a form that a trusted proxy passes on without
// the address of the browser is refused, because everybody would count as
// the proxy; a page is served. A form that names an address, or comes to
// the listener directly, is taken.
func TestHandler_SilentProxy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, remote, xff string
		want                      int
	}{
		{"form, silent proxy", http.MethodPost, proxyPeer, "", http.StatusForbidden},
		{"page, silent proxy", http.MethodGet, proxyPeer, "", http.StatusOK},
		{"form, proxy", http.MethodPost, proxyPeer, "203.0.113.50", http.StatusOK},
		{"form, two proxies", http.MethodPost, proxyPeer, "203.0.113.50, 198.51.100.9", http.StatusOK},
		{"form, direct", http.MethodPost, browser, "", http.StatusOK},
	} {
		ts := newTestServer(t, func(c *Config) { c.TrustedProxies = []string{"192.0.2.10", "198.51.100.0/24"} })
		h := map[string]string{"Sec-Fetch-Site": "same-origin"}
		if tc.xff != "" {
			h["X-Forwarded-For"] = tc.xff
		}
		w := ts.do(request{remote: tc.remote, method: tc.method, header: h})
		if w.Code != tc.want || (ts.app.hits == 0) != (tc.want != http.StatusOK) {
			t.Errorf("%s: %d, want %d; hits %d", tc.name, w.Code, tc.want, ts.app.hits)
		}
		if said := strings.Contains(ts.logs.String(), "sends no X-Forwarded-For"); said != (tc.want != http.StatusOK) {
			t.Errorf("%s: the log says it: %v", tc.name, said)
		}
	}
}

// TestHandler_ProxyInPlaceOfPerson is TESTING.md 506: a chain that names
// only trusted proxies gives the first of them, the form is served, the
// pages learn that the address is not the one of a person, and the log says
// so once a minute; an empty header is the same as none.
func TestHandler_ProxyInPlaceOfPerson(t *testing.T) {
	t.Parallel()
	const warning = "the address of a person is not known"
	for _, tc := range []struct {
		name, method, xff string
		want              int
		client            string
		proxy             bool
	}{
		{"the outer proxy only", http.MethodPost, "198.51.100.9", http.StatusOK, "198.51.100.9", true},
		{"proxies only", http.MethodPost, "198.51.100.7, 198.51.100.9", http.StatusOK, "198.51.100.7", true},
		{"proxies only, a page", http.MethodGet, "198.51.100.9", http.StatusOK, "198.51.100.9", true},
		{"a person behind both", http.MethodPost, "198.51.100.7, 203.0.113.50, 198.51.100.9", http.StatusOK, "203.0.113.50", false},
		{"an empty header", http.MethodPost, " ", http.StatusForbidden, "", false},
		{"no address in the header", http.MethodPost, "198.51.100.9, ", http.StatusBadRequest, "", false},
	} {
		ts := newTestServer(t, func(c *Config) { c.TrustedProxies = []string{"192.0.2.10", "198.51.100.0/24"} })
		q := request{remote: proxyPeer, method: tc.method, header: map[string]string{"Sec-Fetch-Site": "same-origin", "X-Forwarded-For": tc.xff}}
		for range 2 {
			if w := ts.do(q); w.Code != tc.want {
				t.Errorf("%s: %d, want %d", tc.name, w.Code, tc.want)
			}
		}
		if tc.want != http.StatusOK {
			if ts.app.hits != 0 {
				t.Errorf("%s: reached the pages", tc.name)
			}
			continue
		}
		if ts.app.client.String() != tc.client || ts.app.proxy != tc.proxy {
			t.Errorf("%s: client %s, proxy %v", tc.name, ts.app.client, ts.app.proxy)
		}
		lines := 0
		if tc.proxy && tc.method == http.MethodPost {
			lines = 1
		}
		logs := ts.logs.String()
		if n := strings.Count(logs, warning); n != lines || lines == 1 && !strings.Contains(logs, tc.client) {
			t.Errorf("%s: %d lines of the log, want %d:\n%s", tc.name, n, lines, logs)
		}
	}
}

// TestHandler_WithoutOwnTLS: without a certificate only a trusted proxy
// that speaks HTTPS to the browser is served.
func TestHandler_WithoutOwnTLS(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		q        request
		want     int
		location string
	}{
		{"proxy over https", request{remote: proxyPeer, header: map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.50"}}, http.StatusOK, ""},
		{"proxy, HTTPS in upper case", request{remote: proxyPeer, header: map[string]string{"X-Forwarded-Proto": "HTTPS"}}, http.StatusOK, ""},
		{"direct browser", request{remote: browser, header: map[string]string{"X-Forwarded-Proto": "https"}}, http.StatusForbidden, ""},
		{"proxy over http", request{remote: proxyPeer, target: "/sign-in", header: map[string]string{"X-Forwarded-Proto": "http"}}, http.StatusPermanentRedirect, baseOrigin + "/sign-in"},
		{"proxy without the header", request{remote: proxyPeer}, http.StatusPermanentRedirect, baseOrigin + "/"},
		{"form over http", request{remote: proxyPeer, method: http.MethodPost, header: map[string]string{"Sec-Fetch-Site": "same-origin"}, body: "a=1"}, http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		ts := newTestServer(t, behindProxy)
		w := ts.do(tc.q)
		if w.Code != tc.want || w.Header().Get("Location") != tc.location {
			t.Errorf("%s: %d %q, want %d %q", tc.name, w.Code, w.Header().Get("Location"), tc.want, tc.location)
		}
		if (ts.app.hits == 1) != (tc.want == http.StatusOK) {
			t.Errorf("%s: hits %d", tc.name, ts.app.hits)
		}
		checkHeaders(t, w.Header(), ruleBelow)
	}
}

func TestHandler_Health(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, func(c *Config) { c.TrustedProxies = []string{"127.0.0.1"} })
	cases := []struct {
		name string
		q    request
		want int
	}{
		{"loopback", request{target: HealthPath, remote: "127.0.0.1:5000"}, http.StatusNoContent},
		{"loopback IPv6", request{target: HealthPath, remote: "[::1]:5000"}, http.StatusNoContent},
		{"loopback, any Host", request{target: HealthPath, remote: "127.0.0.1:5000", host: "127.0.0.1:8443"}, http.StatusNoContent},
		{"loopback HEAD", request{method: http.MethodHead, target: HealthPath, remote: "127.0.0.1:5000"}, http.StatusNoContent},
		{"loopback POST", request{method: http.MethodPost, target: HealthPath, remote: "127.0.0.1:5000"}, http.StatusNotFound},
		{"outside", request{target: HealthPath}, http.StatusNotFound},
		{"outside, forged header", request{target: HealthPath, header: map[string]string{"X-Forwarded-For": "127.0.0.1"}}, http.StatusNotFound},
	}
	for _, tc := range cases {
		if w := ts.do(tc.q); w.Code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, w.Code, tc.want)
		}
	}
	if ts.app.hits != 0 {
		t.Fatalf("the health check reached the pages %d times", ts.app.hits)
	}
}

// TestHandler_HealthOnBoundAddress: a listener bound to one address
// answers the health check to that address only.
func TestHandler_HealthOnBoundAddress(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, nil)
	ask := func(remote, local string) int {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, baseOrigin+HealthPath, nil)
		r.RemoteAddr = remote
		if local != "" {
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local)))))
		}
		w := httptest.NewRecorder()
		ts.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if got := ask("192.0.2.5:40000", "192.0.2.5:8443"); got != http.StatusNoContent {
		t.Errorf("the machine itself: %d", got)
	}
	if got := ask("192.0.2.6:40000", "192.0.2.5:8443"); got != http.StatusNotFound {
		t.Errorf("a neighbor: %d", got)
	}
	if got := ask("192.0.2.5:40000", ""); got != http.StatusNotFound {
		t.Errorf("no local address: %d", got)
	}
}

// TestHandler_PanicHidden: a failure of a page gives an answer without
// details, and the log carries no value of the panic.
func TestHandler_PanicHidden(t *testing.T) {
	t.Parallel()
	for target, kind := range map[string]string{"/panic": "index out of range", "/panic-value": "panic=string"} {
		// A server of its own: the log has one such line a minute.
		ts := newTestServer(t, nil)
		w := ts.do(request{target: target})
		if w.Code != http.StatusInternalServerError || w.Body.Len() != 0 {
			t.Fatalf("%s: %d %q", target, w.Code, w.Body.String())
		}
		logs := ts.logs.String()
		if !strings.Contains(logs, "request handler failed") || !strings.Contains(logs, kind) {
			t.Fatalf("%s: the failure is not logged:\n%s", target, logs)
		}
		if strings.Contains(logs, "secret-value-in-panic") {
			t.Fatalf("the log repeats the value of a panic:\n%s", logs)
		}
	}
}

func TestRedirect_NoBody(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	Redirect(w, "/sign-in")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in" || w.Body.Len() != 0 {
		t.Fatalf("%d %q %q", w.Code, w.Header().Get("Location"), w.Body.String())
	}
}

func TestNewServer_InvalidConfig(t *testing.T) {
	t.Parallel()
	cfg := validConfig()
	cfg.BaseURL = "https://other.example.org"
	if _, err := NewServer(Options{Config: cfg}); err == nil {
		t.Fatal("an invalid configuration was accepted")
	}
}

// --- a real listener ---

type live struct {
	addr   string
	client *http.Client
	stop   func()
	app    *seen
	logs   *lockedLog
}

// lockedLog is a log the server writes while the test reads it.
type lockedLog struct {
	mu  sync.Mutex
	out strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.out.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.out.String()
}

// startLive serves a configuration on a loopback port.
func startLive(t *testing.T, edit func(c *Config)) *live {
	t.Helper()
	cert, key := webtest.Certificate(t, "admin.example.org")
	cfg := validConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.TLS = TLS{Cert: cert, Key: key}
	if edit != nil {
		edit(&cfg)
	}
	app, logs := &seen{}, &lockedLog{}
	srv, err := NewServer(Options{Config: cfg, App: app, Logger: applog.New(logs, applog.Settings{JSON: true}, nil).Logger()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := srv.Listen(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	l := &live{addr: ln.Addr().String(), app: app, logs: logs}
	l.stop = func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("the server did not stop")
		}
	}
	t.Cleanup(l.stop)
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	pool.AppendCertsFromPEM(pem)
	l.client = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "admin.example.org", MinVersion: tls.VersionTLS12},
			Proxy:           nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return l
}

func (l *live) get(t *testing.T, target string) (int, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+l.addr+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "admin.example.org"
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header
}

func TestServe_TLS(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	status, header := l.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	checkHeaders(t, header, ruleBelow)
	if l.app.client.String() != "127.0.0.1" {
		t.Fatalf("client %s", l.app.client)
	}
	if status, _ := l.get(t, HealthPath); status != http.StatusNoContent {
		t.Fatalf("health: %d", status)
	}
	// Plain HTTP on the TLS port gets no page.
	c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: admin.example.org\r\n\r\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	if strings.Contains(line, "200") {
		t.Fatalf("a request without TLS was served: %q", line)
	}
}

// TestServe_OldCiphers covers TESTING.md 473 for the pages: a client that
// knows AES-CBC only gets no connection, one of today without TLS 1.3 does.
func TestServe_OldCiphers(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	for _, c := range []struct {
		name   string
		suites []uint16
		ok     bool
	}{
		{"new", nil, true},
		{"AES-CBC only", []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA}, false},
	} {
		d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: c.suites}}
		conn, err := d.DialContext(context.Background(), "tcp", l.addr)
		if err == nil {
			_ = conn.Close()
		}
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestServe_HeaderLimit(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+l.addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "admin.example.org"
	// net/http reads 4096 bytes over MaxHeaderBytes before it refuses.
	req.Header.Set("X-Filler", strings.Repeat("a", MaxHeaderBytes+8192))
	resp, err := l.client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if l.app.hits != 0 {
		t.Fatal("a request with oversized headers reached the pages")
	}
}

func TestServe_BadCertificate(t *testing.T) {
	t.Parallel()
	cfg := validConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.TLS = TLS{Cert: "/nonexistent/tls.crt", Key: "/nonexistent/tls.key"}
	srv, err := NewServer(Options{Config: cfg, App: &seen{}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := srv.Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(context.Background(), ln); err == nil || !strings.Contains(err.Error(), "tls:") {
		t.Fatalf("got %v", err)
	}
}

// proxyDial opens a TLS connection that starts with a PROXY header.
func proxyDial(t *testing.T, l *live, header []byte) (int, error) {
	t.Helper()
	raw, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := raw.Write(header); err != nil {
		return 0, err
	}
	tc := tls.Client(raw, l.client.Transport.(*http.Transport).TLSClientConfig)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: admin.example.org\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func proxyV2(cmd byte, fam byte, body []byte) []byte {
	h := append([]byte{}, proxyV2Sig...)
	h = append(h, 0x20|cmd, fam)
	h = binary.BigEndian.AppendUint16(h, uint16(len(body)))
	return append(h, body...)
}

func TestServe_ProxyProtocol(t *testing.T) {
	t.Parallel()
	v4 := append(netip.MustParseAddr("203.0.113.9").AsSlice(), netip.MustParseAddr("192.0.2.1").AsSlice()...)
	v4 = append(v4, 0x9c, 0x40, 0x20, 0xfb)
	a6, b6 := netip.MustParseAddr("2001:db8::9").As16(), netip.MustParseAddr("2001:db8::1").As16()
	v6 := append(append(a6[:], b6[:]...), 0x9c, 0x40, 0x20, 0xfb)
	cases := []struct {
		name   string
		header []byte
		want   string // empty: the connection is refused
	}{
		{"v1 TCP4", []byte("PROXY TCP4 203.0.113.9 192.0.2.1 40000 8443\r\n"), "203.0.113.9"},
		{"v1 TCP6", []byte("PROXY TCP6 2001:db8::9 2001:db8::1 40000 8443\r\n"), "2001:db8::9"},
		{"v1 UNKNOWN", []byte("PROXY UNKNOWN\r\n"), "127.0.0.1"},
		{"v2 TCP4", proxyV2(1, 0x11, v4), "203.0.113.9"},
		{"v2 TCP6", proxyV2(1, 0x21, v6), "2001:db8::9"},
		{"v2 LOCAL", proxyV2(0, 0x00, nil), "127.0.0.1"},
		{"v2 with TLVs", proxyV2(1, 0x11, append(append([]byte{}, v4...), 0x04, 0x00, 0x01, 0x00)), "203.0.113.9"},
		{"no header", nil, ""},
		{"v1 wrong family", []byte("PROXY TCP4 2001:db8::9 192.0.2.1 40000 8443\r\n"), ""},
		{"v1 without CR", []byte("PROXY TCP4 203.0.113.9 192.0.2.1 40000 8443\n"), ""},
		{"v1 too long", []byte("PROXY TCP4 " + strings.Repeat("1", 120) + "\r\n"), ""},
		{"v2 short address", proxyV2(1, 0x11, v4[:8]), ""},
		{"v2 unknown command", proxyV2(3, 0x11, v4), ""},
		{"v2 unix socket", proxyV2(1, 0x31, make([]byte, 216)), ""},
		{"v2 oversized", append(append([]byte{}, proxyV2Sig...), 0x21, 0x11, 0xff, 0xff), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := startLive(t, func(c *Config) { c.ProxyProtocol, c.TrustedProxies = true, []string{"127.0.0.1"} })
			status, err := proxyDial(t, l, tc.header)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("a connection without a valid header was served: %d", status)
				}
				if l.app.hits != 0 {
					t.Fatal("the request reached the pages")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if status != http.StatusOK || l.app.client.String() != tc.want {
				t.Fatalf("%d client %s, want %s", status, l.app.client, tc.want)
			}
		})
	}
}

// TestServe_ProxyProtocolUntrustedPeer: a peer outside trusted_proxies is
// served without a header and cannot name another address.
func TestServe_ProxyProtocolUntrustedPeer(t *testing.T) {
	t.Parallel()
	l := startLive(t, func(c *Config) { c.ProxyProtocol, c.TrustedProxies = true, []string{"192.0.2.10"} })
	if status, _ := l.get(t, "/"); status != http.StatusOK || l.app.client.String() != "127.0.0.1" {
		t.Fatalf("%d client %s", status, l.app.client)
	}
	if _, err := proxyDial(t, l, []byte("PROXY TCP4 203.0.113.9 192.0.2.1 40000 8443\r\n")); err == nil {
		t.Fatal("a header of an untrusted peer was accepted")
	}
}

// TestHandler_ProxyProtocolWithoutOwnTLS: behind the PROXY protocol the
// trust belongs to the TCP peer, not to the address the header gives.
func TestHandler_ProxyProtocolWithoutOwnTLS(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, func(c *Config) { behindProxy(c); c.ProxyProtocol = true })
	serve := func(direct, remote string, h map[string]string) (*httptest.ResponseRecorder, netip.Addr) {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, baseOrigin+"/", nil)
		r.RemoteAddr = remote
		for k, v := range h {
			r.Header.Set(k, v)
		}
		r = r.WithContext(context.WithValue(r.Context(), connKey{}, netip.MustParseAddr(direct)))
		w := httptest.NewRecorder()
		ts.Handler().ServeHTTP(w, r)
		return w, ts.app.client
	}
	https := map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "198.18.0.1"}
	if w, client := serve("192.0.2.10", browser, https); w.Code != http.StatusOK || client.String() != "203.0.113.7" {
		t.Fatalf("trusted proxy: %d client %s", w.Code, client)
	}
	if w, _ := serve("203.0.113.99", browser, https); w.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer: %d", w.Code)
	}
}

func TestListen_ConnectionLimit(t *testing.T) {
	t.Parallel()
	inner, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &limitListener{Listener: inner, slots: make(chan struct{}, 2)}
	defer ln.Close()
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var held []net.Conn
	for i := 0; i < 3; i++ {
		c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	for i := 0; i < 2; i++ {
		held = append(held, <-accepted)
	}
	select {
	case <-accepted:
		t.Fatal("a third connection was accepted over the limit")
	case <-time.After(200 * time.Millisecond):
	}
	_ = held[0].Close()
	_ = held[0].Close()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("a freed slot was not reused")
	}
	_ = held[1].Close()
}
