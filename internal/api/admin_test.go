package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
)

type fakeEmergency struct {
	user, secret string
	ok           bool
}

func (f fakeEmergency) EmergencyTOTPSecret() (string, string, bool) { return f.user, f.secret, f.ok }

// testTOTPSecret is the test key of RFC 6238 appendix B in base32; it
// protects nothing.
var testTOTPSecret = totp.EncodeSecret([]byte("12345678901234567890"))

func (e *env) ipcDo(method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request(method, path, "", ""))
	return w
}

// TestAdminTOTP_IPCOnly: the 2FA secret of the emergency administrator
// leaves the daemon on the IPC socket only, every call is audited and the
// secret is in no event.
func TestAdminTOTP_IPCOnly(t *testing.T) {
	e := newEnv(t, nil)
	e.s.o.Emergency = fakeEmergency{user: "rescue", secret: testTOTPSecret, ok: true}

	w := e.ipcDo("GET", "/v1/admin/totp")
	if w.Code != http.StatusOK {
		t.Fatalf("IPC: %d %s", w.Code, w.Body.String())
	}
	got := decode[AdminTOTP](t, w)
	if got.User != "rescue" || got.Secret != testTOTPSecret {
		t.Errorf("answer = %+v", got)
	}
	wantURI := "otpauth://totp/Insigno:rescue?algorithm=SHA1&digits=6&issuer=Insigno&period=30&secret=" + testTOTPSecret
	if got.URI != wantURI {
		t.Errorf("uri = %q, want %q", got.URI, wantURI)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}

	// Over TCP no token opens it: not even admin.
	for _, tok := range []string{tokAdmin, tokEvents} {
		w := e.do("GET", "/v1/admin/totp", tok, "")
		if er := decode[apiError](t, w); w.Code != http.StatusForbidden || er.Code != "ipc_only" {
			t.Errorf("TCP: %d %+v", w.Code, er)
		}
		if strings.Contains(w.Body.String(), testTOTPSecret) {
			t.Fatal("secret in a refusal")
		}
	}
	if w := e.do("GET", "/v1/admin/totp", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("TCP without a token: %d", w.Code)
	}

	e.s.denials.Flush()
	if no := e.records(events.APIDenied); len(no) != 3 {
		t.Errorf("api_denied events: %+v, want one for each token and one without", no)
	}
	calls := e.records(events.APICall)
	if len(calls) != 1 {
		t.Fatalf("api_call events: %d, want 1", len(calls))
	}
	if d := calls[0].Data; d["path"] != "/v1/admin/totp" || d["token_name"] != "ipc" || d["client_ip"] != "local" || d["status"] != http.StatusOK {
		t.Errorf("audit of the IPC call: %v", d)
	}
	for _, r := range e.bus.Since(0, 0) {
		if strings.Contains(string(r.JSON()), testTOTPSecret) {
			t.Fatalf("secret in an event: %s", r.JSON())
		}
	}
	schematest.Check(t, e.bus.Since(0, 0)...)
}

func TestAdminTOTP_NotConfigured(t *testing.T) {
	e := newEnv(t, nil)
	if w := e.ipcDo("GET", "/v1/admin/totp"); w.Code != http.StatusNotFound {
		t.Errorf("no web API: %d", w.Code)
	}
	e.s.o.Emergency = fakeEmergency{}
	if w := e.ipcDo("GET", "/v1/admin/totp"); w.Code != http.StatusNotFound {
		t.Errorf("no emergency administrator: %d", w.Code)
	}
}
