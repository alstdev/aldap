package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestPrivacyLogVerify covers TESTING.md 453 for the CLI: the check says
// what it compared and names what does not match; a mismatch is exit code
// 1, so a scheduled job notices it.
func TestPrivacyLogVerify(t *testing.T) {
	var body atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/privacy/log/verify" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	t.Cleanup(srv.Close)
	for _, tt := range []struct {
		name, body string
		args       []string
		code       int
		want       []string
	}{
		{"match", `{"checked":"2026-12-24T01:00:00Z","ok":true,"entries":41,"history":7,"seal_days":30,"last_seal":"2026-12-24","mismatches":[]}`, nil, 0,
			[]string{"41 records of the log, 7 changes of the own directory", "seals 30, the last of 2026-12-24", "the log matches"}},
		{"no seals", `{"checked":"2026-12-24T01:00:00Z","ok":true,"entries":1,"seals":"not_set","mismatches":[]}`, nil, 0,
			[]string{"without seals: privacy.seal_dir is not set"}},
		{"volume", `{"checked":"2026-12-24T01:00:00Z","ok":true,"entries":1,"seals":"unavailable","mismatches":[]}`, nil, 0,
			[]string{"without seals: the directory of privacy.seal_dir cannot be read"}},
		{"mismatch", `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":41,"seal_days":2,"last_seal":"2026-12-24","mismatches":[
			{"log":"actions","reason":"changed","number":17,"time":"2026-12-20T10:00:00Z","action":"view","account":"o.koval","seal":"2026-12-21"},
			{"log":"directory","reason":"missing","number":3,"to":9},{"log":"seals","reason":"newer"}]}`, nil, exitError,
			[]string{"log of actions", "the record was changed", "17", "o.koval", "2026-12-21", "3-9", "a record is missing", "file of the seals", "newer", "copy the store"}},
		{"json", `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":2,"mismatches":[{"log":"seals","reason":"gone","seal":"2026-12-23"}]}`, []string{"--json"}, exitError,
			[]string{`"reason": "gone"`, `"ok": false`}},
	} {
		body.Store(tt.body)
		res := runApp(t, "", false, append([]string{"--url", srv.URL, "--token-file", tokenFile(t), "privacy", "log", "verify"}, tt.args...)...)
		if res.code != tt.code {
			t.Errorf("%s: exit code %d, want %d: %+v", tt.name, res.code, tt.code, res)
		}
		for _, want := range tt.want {
			if !strings.Contains(res.stdout, want) {
				t.Errorf("%s: %q is missing in %q", tt.name, want, res.stdout)
			}
		}
	}
}
