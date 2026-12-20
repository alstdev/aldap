package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// TestClient_ServiceCalls: the actions on the service, the recording and
// the diagnostic bundle ask their own addresses of the core with their
// methods and values, as the administrator of the session.
func TestClient_ServiceCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	cases := []struct {
		name, method, path, body, answer string
		call                             func(c *Client) (any, error)
		out                              any
	}{
		{"reload", http.MethodPost, "reload", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminReload(ctx, browser) }, nil},
		{"copy now", http.MethodPost, "store/backup", ``, `{"file":"aldap-store-20261220T090000Z.tar","taken":"2026-12-20T09:00:00Z","bytes":4096}`,
			func(c *Client) (any, error) { return c.AdminBackupNow(ctx, browser) },
			BackupCopy{File: "aldap-store-20261220T090000Z.tar", Taken: at, Bytes: 4096}},
		{"store unlock", http.MethodPost, "store/unlock", ``, `{"mode":"vault","configured":true,"state":"locked","reason":"keyholder","blocks":0}`,
			func(c *Client) (any, error) { return c.AdminStoreUnlock(ctx, browser) },
			Store{Mode: "vault", Configured: true, State: "locked", Reason: "keyholder"}},
		{"admin link revoke", http.MethodDelete, "admins/o.koval/link", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminAdminLinkRevoke(ctx, browser, "o.koval") }, nil},
		{"recording", http.MethodGet, "apps/team%2Fchat/record", ``, `{"profile":"team/chat","file":true,"on":true,"files":[{"index":0,"bytes":12,"modified":"2026-12-20T09:00:00Z"}]}`,
			func(c *Client) (any, error) { return c.AdminRecording(ctx, browser, "team/chat") },
			Recording{Profile: "team/chat", File: true, On: true, Files: []RecordingFile{{Index: 0, Bytes: 12, Modified: at}}}},
		{"record on", http.MethodPost, "apps/chat/record", `{"state":"on"}`, ``,
			func(c *Client) (any, error) { return nil, c.AdminRecord(ctx, browser, "chat", true) }, nil},
		{"record off", http.MethodPost, "apps/chat/record", `{"state":"off"}`, ``,
			func(c *Client) (any, error) { return nil, c.AdminRecord(ctx, browser, "chat", false) }, nil},
		{"replay", http.MethodPost, "apps/chat/replay", `{"index":2}`,
			`{"profile":"chat","index":2,"total":3,"same":2,"more":false,"diffs":[{"line":4,"filter":"(uid=dan)","result_code":[0,32],"missing_count":0,"extra_count":0}],"hidden":0}`,
			func(c *Client) (any, error) { return c.AdminReplay(ctx, browser, "chat", 2) },
			ReplayReport{Profile: "chat", Index: 2, Total: 3, Same: 2, Diffs: []ReplayDiff{{Line: 4, Filter: "(uid=dan)", ResultCode: []int{0, 32}}}}},
		{"recording file", http.MethodGet, "apps/chat/record/1", ``, "{\"filter\":\"(uid=dan)\"}\n",
			func(c *Client) (any, error) { return readAll(c.AdminRecordingFile(ctx, browser, "chat", 1)) }, "{\"filter\":\"(uid=dan)\"}\n"},
		{"diagnostics", http.MethodGet, "diagnostics", ``, "\x1f\x8b bundle",
			func(c *Client) (any, error) { return readAll(c.AdminDiagnostics(ctx, browser)) }, "\x1f\x8b bundle"},
	}
	for _, tc := range cases {
		var method, path, body, session, token string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.EscapedPath(), string(data)
			session, token = r.Header.Get("X-Aldap-Session"), r.Header.Get("X-Aldap-Csrf")
			_, _ = w.Write([]byte(tc.answer))
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != "/v1/web/admin/"+tc.path {
			t.Errorf("%s: %s %s, want %s /v1/web/admin/%s", tc.name, method, path, tc.method, tc.path)
		}
		if body != tc.body {
			t.Errorf("%s: body %s, want %s", tc.name, body, tc.body)
		}
		if session != browser.Session || token != browser.CSRF {
			t.Errorf("%s: the call carries session %q and token %q", tc.name, session, token)
		}
		if tc.out != nil && !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
}

// readAll reads and closes a file the core sent.
func readAll(rc io.ReadCloser, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(rc)
	if cerr := rc.Close(); err == nil {
		err = cerr
	}
	return string(data), err
}

// TestClient_ServiceRefusals: a refused download returns no file and
// the error the console tells apart; the codes of the actions on the
// service and of the recording reach the console.
func TestClient_ServiceRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		status int
		code   string
		want   error
	}{
		{http.StatusForbidden, "step_up_required", ErrStepUp},
		{http.StatusForbidden, "permit_required", ErrPermit},
		{http.StatusForbidden, "forbidden", ErrForbidden},
		{http.StatusNotFound, "not_found", ErrNotFound},
		{http.StatusServiceUnavailable, "unavailable", ErrUnavailable},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"error":"text","code":"` + tc.code + `"}`))
		})
		downloads := map[string]func() (io.ReadCloser, error){
			"recording file": func() (io.ReadCloser, error) { return c.AdminRecordingFile(ctx, browser, "chat", 0) },
			"diagnostics":    func() (io.ReadCloser, error) { return c.AdminDiagnostics(ctx, browser) },
		}
		for name, call := range downloads {
			rc, err := call()
			if rc != nil || !errors.Is(err, tc.want) {
				t.Errorf("%s %s: %v %v, want %v", name, tc.code, rc, err, tc.want)
			}
		}
	}
	for _, tc := range []struct {
		code string
		call func(c *Client) error
	}{
		{CodeInvalidConfig, func(c *Client) error { return c.AdminReload(ctx, browser) }},
		{CodeBackupRecent, func(c *Client) error { _, err := c.AdminBackupNow(ctx, browser); return err }},
		{CodeNoBackupDir, func(c *Client) error { _, err := c.AdminBackupNow(ctx, browser); return err }},
		{CodeNoRecordFile, func(c *Client) error { return c.AdminRecord(ctx, browser, "chat", true) }},
		{CodeRecordingInvalid, func(c *Client) error { _, err := c.AdminReplay(ctx, browser, "chat", 0); return err }},
	} {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"text","code":"` + tc.code + `"}`))
		})
		var refusal *Error
		if err := tc.call(c); !errors.As(err, &refusal) || refusal.Code != tc.code {
			t.Errorf("%s: %v", tc.code, err)
		}
	}
	_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"text","code":"` + CodeBackupFailed + `"}`))
	})
	var refusal *Error
	if _, err := c.AdminBackupNow(ctx, browser); !errors.As(err, &refusal) || refusal.Code != CodeBackupFailed {
		t.Errorf("a failed copy: %v", err)
	}
}

// TestRecordingFileName: the name of a downloaded file of the recording
// holds only letters, digits, '-' and '_'.
func TestRecordingFileName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		app   string
		index int
		want  string
	}{
		{"chat", 0, "aldap-record-chat.jsonl"},
		{"chat", 3, "aldap-record-chat-3.jsonl"},
		{`team/chat "x"`, 1, "aldap-record-team_chat__x_-1.jsonl"},
		{"wiki_2-a", 0, "aldap-record-wiki_2-a.jsonl"},
	} {
		if got := RecordingFileName(tc.app, tc.index); got != tc.want {
			t.Errorf("%q %d: %q, want %q", tc.app, tc.index, got, tc.want)
		}
	}
}
