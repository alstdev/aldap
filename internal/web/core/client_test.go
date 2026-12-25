package core

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Example token of the tests, never a real one.
const testToken = "example-token-0123456789abcdef-0123456789abcdef"

func caOf(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func serve(t *testing.T, h http.HandlerFunc) (*httptest.Server, *Client) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	c, err := New(Options{URL: srv.URL, CA: caOf(srv), Token: testToken, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

var browser = Caller{Addr: netip.MustParseAddr("::ffff:203.0.113.7"), Agent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0\r\nX-Injected: 1 é", Session: "sess", CSRF: "tok"}

func TestNew_Options(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ca := caOf(srv)
	cases := []struct {
		name string
		o    Options
		want string
	}{
		{"http", Options{URL: "http://core.example.org:8444", CA: ca, Token: testToken}, "must start with https://"},
		{"no scheme", Options{URL: "core.example.org:8444", CA: ca, Token: testToken}, "not a URL"},
		{"path", Options{URL: "https://core.example.org:8444/v1", CA: ca, Token: testToken}, "without a path"},
		{"password in the address", Options{URL: "https://u:p@core.example.org:8444", CA: ca, Token: testToken}, "without a path"},
		{"query", Options{URL: "https://core.example.org:8444?x=1", CA: ca, Token: testToken}, "without a path"},
		{"no token", Options{URL: "https://core.example.org:8444", CA: ca}, "token of the web client is empty"},
		{"no CA", Options{URL: "https://core.example.org:8444", Token: testToken}, "holds no certificate"},
		{"CA is not PEM", Options{URL: "https://core.example.org:8444", CA: []byte("certificate"), Token: testToken}, "holds no certificate"},
	}
	for _, tc := range cases {
		_, err := New(tc.o)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: the error repeats the token", tc.name)
		}
	}
	c, err := New(Options{URL: "https://core.example.org:8444/", CA: ca, Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	tr := c.hc.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("the client would use a proxy of the environment")
	}
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs == nil {
		t.Error("the certificate of the core is not checked against the given CA only")
	}
	if c.hc.Timeout != DefaultTimeout {
		t.Errorf("timeout %v", c.hc.Timeout)
	}
}

func TestClient_RequestHeaders(t *testing.T) {
	t.Parallel()
	var got http.Header
	var method, path, body string
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got, method, path = r.Header.Clone(), r.Method, r.URL.Path
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"session":"s","csrf":"c","account":"j.smith","kind":"directory","role":"admin","expires":"2026-12-10T11:00:00Z","step_up_required":false}`))
	})
	login, err := c.AdminLogin(context.Background(), browser, KindDirectory, "j.smith", "example password 1", "123456", "a-key")
	if err != nil {
		t.Fatal(err)
	}
	if login.Session != "s" || login.CSRF != "c" || login.Account != "j.smith" || login.Expires.IsZero() {
		t.Fatalf("login: %+v", login.SessionInfo)
	}
	if method != http.MethodPost || path != "/v1/web/admin/login" {
		t.Fatalf("%s %s", method, path)
	}
	want := map[string]string{
		"Authorization":       "Bearer " + testToken,
		"Content-Type":        "application/json",
		"Accept":              "application/json",
		"X-Aldap-Client-Addr": "203.0.113.7",
		// Two codes, never the header of the browser (SPEC §42.14).
		"X-Aldap-Client-Agent": "firefox/linux",
		"X-Aldap-Session":      "sess",
		"X-Aldap-Csrf":         "tok",
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Get(k), v)
		}
	}
	if body != `{"kind":"directory","username":"j.smith","password":"example password 1","code":"123456","key":"a-key"}` {
		t.Fatalf("body %s", body)
	}
}

// TestClient_RenewedSession: the new cookie of a session after a 2FA code
// reaches the caller, with a refusal of the action too (SPEC §43.8).
func TestClient_RenewedSession(t *testing.T) {
	t.Parallel()
	status, next := http.StatusOK, "next"
	_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		if next != "" {
			w.Header().Set("X-Aldap-Session", next)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"no","code":"conflict"}`))
	})
	who, got := browser, ""
	who.Renewed = func(id string) { got = id }
	if err := c.AdminStepUp(context.Background(), who, "123456"); err != nil || got != "next" {
		t.Errorf("a right code: %v, new cookie %q", err, got)
	}
	status, next, got = http.StatusConflict, "again", ""
	if err := c.AdminStepUp(context.Background(), who, "123456"); err == nil || got != "again" {
		t.Errorf("a refusal after a right code: %v, new cookie %q", err, got)
	}
	status, next, got = http.StatusForbidden, "", "unchanged"
	if err := c.AdminStepUp(context.Background(), who, "000000"); err == nil || got != "unchanged" {
		t.Errorf("a wrong code: %v, cookie %q", err, got)
	}
	// A caller that keeps no cookie gets no call.
	next = "again"
	if err := c.AdminStepUp(context.Background(), browser, "123456"); err == nil {
		t.Error("the refusal is lost")
	}
}

func TestClient_AnonymousCall(t *testing.T) {
	t.Parallel()
	var got http.Header
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{"mode":"vault","kinds":["emergency"]}`))
	})
	if _, err := c.AdminInfo(context.Background(), Caller{Addr: netip.MustParseAddr("2001:db8::5"), Agent: strings.Repeat("a", 1000)}); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-Aldap-Session") != "" || got.Get("X-Aldap-Csrf") != "" || got.Get("Content-Type") != "" {
		t.Fatalf("headers of a call without a session: %v", got)
	}
	if got.Get("X-Aldap-Client-Addr") != "2001:db8::5" || got.Get("X-Aldap-Client-Agent") != "other/other" {
		t.Fatalf("addr %q agent %q", got.Get("X-Aldap-Client-Addr"), got.Get("X-Aldap-Client-Agent"))
	}
}

func TestClient_PathEscaping(t *testing.T) {
	t.Parallel()
	var raw string
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		raw = r.URL.EscapedPath()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"nothing is held","code":"not_held"}`))
	})
	_, err := c.AdminHeld(context.Background(), browser, "../login?x=1#y z")
	if !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if raw != "/v1/web/admin/sync/..%2Flogin%3Fx=1%23y%20z/held" {
		t.Fatalf("path %s", raw)
	}
}

func TestError_Mapping(t *testing.T) {
	t.Parallel()
	all := []error{ErrUnavailable, ErrSession, ErrCredentials, ErrBusy, ErrForbidden, ErrStepUp, ErrCode, ErrLink, ErrCSRF, ErrNotFound, ErrInvalid, ErrConflict, ErrStoreLocked, ErrPolicy}
	cases := []struct {
		status int
		code   string
		want   []error
	}{
		{401, "session_required", []error{ErrSession}},
		{401, "invalid_credentials", []error{ErrCredentials}},
		{503, "busy", []error{ErrBusy}},
		{403, "step_up_required", []error{ErrStepUp}},
		{403, "invalid_code", []error{ErrCode}},
		{403, "invalid_link", []error{ErrLink}},
		{403, "csrf_failed", []error{ErrCSRF}},
		{403, "forbidden", []error{ErrForbidden}},
		{403, "wrong_step", []error{ErrForbidden}},
		{404, "not_found", []error{ErrNotFound}},
		{404, "not_held", []error{ErrNotFound}},
		{409, "conflict", []error{ErrConflict}},
		{400, "bad_request", []error{ErrInvalid}},
		{400, "policy", []error{ErrPolicy}},
		{422, "invalid", []error{ErrInvalid}},
		{503, "store_locked", []error{ErrStoreLocked}},
		{500, "internal", []error{ErrUnavailable}},
		{503, "unavailable", []error{ErrUnavailable}},
		{401, "unauthorized", []error{ErrUnavailable}},
		{403, "forbidden_source", []error{ErrUnavailable}},
		{403, "wrong_role", []error{ErrUnavailable}},
	}
	for _, tc := range cases {
		e := &Error{Status: tc.status, Code: tc.code, Message: "text of the core"}
		for _, target := range all {
			want := false
			for _, w := range tc.want {
				want = want || w == target //nolint:errorlint // sentinels are compared by identity here
			}
			if got := errors.Is(e, target); got != want {
				t.Errorf("%d %s: Is(%v) = %v, want %v", tc.status, tc.code, target, got, want)
			}
		}
		if !strings.Contains(e.Error(), tc.code) {
			t.Errorf("%s: %v", tc.code, e)
		}
	}
}

func TestClient_BrokenAnswers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		h    http.HandlerFunc
	}{
		{"error without a code", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>bad gateway</html>"))
		}},
		{"not JSON", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("mode: vault"))
		}},
		{"too large", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"mode":"` + strings.Repeat("a", maxResponse) + `"}`))
		}},
		{"slow", func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, c := serve(t, tc.h)
			_, err := c.AdminInfo(context.Background(), browser)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(err.Error(), testToken) {
				t.Fatalf("the error repeats the token: %v", err)
			}
		})
	}
}

func TestClient_StrictAnswers(t *testing.T) {
	t.Parallel()
	srv, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"mode":"vault","kinds":[],"added_later":1}`))
	})
	if _, err := c.AdminInfo(context.Background(), browser); err != nil {
		t.Fatalf("an unknown field broke the client: %v", err)
	}
	strict, err := New(Options{URL: srv.URL, CA: caOf(srv), Token: testToken, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.AdminInfo(context.Background(), browser); err == nil {
		t.Fatal("the strict client accepted an unknown field")
	}
}

// TestClient_TokenStaysWithTheCore: the token is sent only to the core
// whose certificate the given CA signed, and never follows a redirect.
func TestClient_TokenStaysWithTheCore(t *testing.T) {
	t.Parallel()
	var leaked atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
	}))
	defer other.Close()
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/v1/web/admin/info", http.StatusTemporaryRedirect)
	})
	if _, err := c.AdminInfo(context.Background(), browser); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a redirect was followed: %v", err)
	}
	// A server with a certificate of another CA gets no request at all.
	trusted := httptest.NewTLSServer(http.NotFoundHandler())
	defer trusted.Close()
	wrongCA, err := New(Options{URL: other.URL, CA: caOf(trusted), Token: testToken, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// Both test servers share the certificate of net/http/httptest, so the
	// foreign authority of this case is a fresh one.
	wrongCA.hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()
	if _, err := wrongCA.AdminInfo(context.Background(), browser); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an untrusted certificate was accepted: %v", err)
	}
	if n := leaked.Load(); n != 0 {
		t.Fatalf("the token reached another server %d times", n)
	}
	// Plain HTTP is refused before any connection.
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
	defer plain.Close()
	if _, err := New(Options{URL: plain.URL, CA: caOf(trusted), Token: testToken}); err == nil {
		t.Fatal("an http address was accepted")
	}
}

func TestClient_CoreDown(t *testing.T) {
	t.Parallel()
	srv, c := serve(t, http.NotFound)
	srv.Close()
	err := c.AdminLogout(context.Background(), browser)
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrSession) {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("the error repeats a secret: %v", err)
	}
}

func TestClient_NoContent(t *testing.T) {
	t.Parallel()
	_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if err := c.AdminLogout(context.Background(), browser); err != nil {
		t.Fatal(err)
	}
	if err := c.AdminLinkAppConfirm(context.Background(), browser, "j.smith", "7KQ4-M2XD-9TPA", "123456"); err != nil {
		t.Fatal(err)
	}
}

func TestEvent_Time(t *testing.T) {
	t.Parallel()
	if got := (Event{TS: "2026-12-10T10:42:00.5Z"}).Time(); got.IsZero() || got.Minute() != 42 {
		t.Fatal(got)
	}
	if !(Event{TS: "yesterday"}).Time().IsZero() {
		t.Fatal("an invalid time was parsed")
	}
}
