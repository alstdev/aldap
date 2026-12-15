package api

import (
	"net/http"
	"testing"
)

// TestPrivacyLog_Params: the log of a person needs the scope admin, an
// account and a page within bounds; it is served with any store, without
// the personal data section (proxy mode with [store]).
func TestPrivacyLog_Params(t *testing.T) {
	e, v := newVaultEnv(t)
	if w := e.do("GET", "/v1/privacy/log?account=alice", tokLocksW, ""); w.Code != http.StatusForbidden {
		t.Errorf("without admin: %d", w.Code)
	}
	w := e.do("GET", "/v1/privacy/log?account=alice&offset=5&limit=10", tokAdmin, "")
	if w.Code != http.StatusOK || decode[PrivacyLog](t, w).Total != 1 || v.lastBy != "log alice 5 10" {
		t.Fatalf("log: %d %s (%s)", w.Code, w.Body.String(), v.lastBy)
	}
	if w := e.do("GET", "/v1/privacy/log?account=bob", tokAdmin, ""); w.Code != http.StatusOK || v.lastBy != "log bob 0 50" {
		t.Errorf("defaults: %d %s", w.Code, v.lastBy)
	}
	for _, q := range []string{"", "account=", "account=a&offset=-1", "account=a&limit=0", "account=a&limit=501", "account=a&offset=x"} {
		if w := e.do("GET", "/v1/privacy/log?"+q, tokAdmin, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", q, w.Code)
		}
	}
	// The requests belong to the section: without it they are not there.
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/privacy/requests", ""},
		{"POST", "/v1/privacy/requests", `{"account":"alice","type":"copy","note":"post"}`},
		{"GET", "/v1/privacy/requests/0123456789abcdef", ""},
		{"POST", "/v1/privacy/requests/0123456789abcdef", `{"outcome":"done"}`},
		{"POST", "/v1/privacy/requests/0123456789abcdef/copy", `{"lang":"uk"}`},
		{"GET", "/v1/privacy/requests/0123456789abcdef/copy", ""},
		{"GET", "/v1/privacy/breaches", ""},
		{"POST", "/v1/privacy/breaches", `{"what":"x","found":"2026-01-02T03:04:00Z"}`},
		{"GET", "/v1/privacy/breaches/0123456789abcdef", ""},
		{"PATCH", "/v1/privacy/breaches/0123456789abcdef", `{"summary":"x"}`},
		{"GET", "/v1/privacy/register?lang=uk", ""},
		{"GET", "/v1/privacy/compliance", ""},
		{"POST", "/v1/privacy/compliance/backup", `{}`},
	} {
		if w := e.do(c.method, c.path, tokAdmin, c.body); w.Code != http.StatusNotFound {
			t.Errorf("%s %s without the section: %d", c.method, c.path, w.Code)
		}
	}
}
