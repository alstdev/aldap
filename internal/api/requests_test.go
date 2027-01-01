package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRequests answers the requests of the admin console as the web API
// of the daemon does.
type fakeRequests struct {
	mu    sync.Mutex
	calls []string
}

const fakeRequestCode = "ABCD2345"

func (f *fakeRequests) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeRequests) ServerRequests() []ServerRequest {
	f.note("list")
	return []ServerRequest{{Prefix: "AB", Kind: RequestSession, State: RequestPending, Account: "alice", Role: "admin", ClientIP: "198.51.100.7"}}
}

func (f *fakeRequests) find(code string) error {
	switch code {
	case fakeRequestCode:
		return nil
	case "ANSWERED":
		return fmt.Errorf("request AN…: %w", ErrAnswered)
	}
	return fmt.Errorf("request: %w", ErrNotFound)
}

func (f *fakeRequests) ServerRequest(code string) (ServerRequest, error) {
	f.note("show " + code)
	if err := f.find(code); err != nil {
		return ServerRequest{}, err
	}
	return ServerRequest{Code: code, Prefix: code[:2], Kind: RequestSession, State: RequestPending, Account: "alice"}, nil
}

func (f *fakeRequests) ApproveRequest(_ context.Context, code string, d time.Duration, by string) (ServerRequest, error) {
	f.note(fmt.Sprintf("approve %s %s %s", code, d, by))
	if err := f.find(code); err != nil {
		return ServerRequest{}, err
	}
	if d > time.Hour {
		return ServerRequest{}, fmt.Errorf("%w: for is longer than permit_max", ErrBadRequest)
	}
	return ServerRequest{Code: code, State: RequestApproved}, nil
}

func (f *fakeRequests) RejectRequest(code, by string) error {
	f.note("reject " + code + " " + by)
	return f.find(code)
}

func (f *fakeRequests) RevokePermit(code, by string) error {
	f.note("revoke " + code + " " + by)
	return f.find(code)
}

func (f *fakeRequests) RevokeAll(by string) int {
	f.note("revoke-all " + by)
	return 3
}

func (e *env) ipcSend(method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request(method, path, "", body))
	return w
}

// TestRequests_IPCOnly is TESTING.md 268: the calls that answer the
// requests of the console work on the IPC socket only; over TCP no token,
// admin included, opens them, and the core is not asked.
func TestRequests_IPCOnly(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeRequests{}
	e.s.o.Requests = f
	calls := []struct{ method, path, body string }{
		{"GET", "/v1/requests", ""},
		{"GET", "/v1/requests/" + fakeRequestCode, ""},
		{"POST", "/v1/requests/" + fakeRequestCode + "/approve", `{"for":"30m"}`},
		{"POST", "/v1/requests/" + fakeRequestCode + "/reject", ""},
		{"POST", "/v1/requests/" + fakeRequestCode + "/revoke", ""},
		{"POST", "/v1/requests/revoke-all", ""},
	}
	for _, c := range calls {
		for _, tok := range []string{tokAdmin, tokEvents} {
			w := e.do(c.method, c.path, tok, c.body)
			if er := decode[apiError](t, w); w.Code != http.StatusForbidden || er.Code != "ipc_only" {
				t.Errorf("TCP %s %s: %d %+v", c.method, c.path, w.Code, er)
			}
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("the core was asked over TCP: %v", f.calls)
	}
	for _, c := range calls {
		w := e.ipcSend(c.method, c.path, c.body)
		if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
			t.Errorf("IPC %s %s: %d %s", c.method, c.path, w.Code, w.Body.String())
		}
	}
	want := []string{"list", "show " + fakeRequestCode, "approve " + fakeRequestCode + " 30m0s ipc", "reject " + fakeRequestCode + " ipc",
		"revoke " + fakeRequestCode + " ipc", "revoke-all ipc"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls: %v", f.calls)
	}
	// The event of a call keeps the first characters of the code only.
	seen := 0
	for _, ev := range e.records("api_call") {
		path, _ := ev.Data["path"].(string)
		if strings.Contains(path, fakeRequestCode) {
			t.Errorf("api_call names the code of the request: %s", path)
		}
		if strings.HasPrefix(path, "/v1/requests/"+fakeRequestCode[:2]+"…") {
			seen++
		}
	}
	if seen == 0 {
		t.Error("no api_call of a request")
	}
}

// TestRequests_Answers: the errors of the requests select the answer; a
// duration under a minute or not a duration is refused before the core.
func TestRequests_Answers(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeRequests{}
	e.s.o.Requests = f
	for _, tc := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"GET", "/v1/requests/AB", "", http.StatusNotFound, "not_found"},
		{"POST", "/v1/requests/ANSWERED/approve", "", http.StatusConflict, "answered"},
		{"POST", "/v1/requests/ANSWERED/reject", "", http.StatusConflict, "answered"},
		{"POST", "/v1/requests/" + fakeRequestCode + "/approve", `{"for":"2h"}`, http.StatusBadRequest, "bad_request"},
		{"POST", "/v1/requests/" + fakeRequestCode + "/approve", `{"for":"30s"}`, http.StatusBadRequest, "bad_request"},
		{"POST", "/v1/requests/" + fakeRequestCode + "/approve", `{"for":"soon"}`, http.StatusBadRequest, "bad_request"},
		{"POST", "/v1/requests/" + fakeRequestCode + "/approve", `{"until":"1h"}`, http.StatusBadRequest, "bad_request"},
	} {
		w := e.ipcSend(tc.method, tc.path, tc.body)
		if er := decode[apiError](t, w); w.Code != tc.status || er.Code != tc.code {
			t.Errorf("%s %s %s: %d %+v", tc.method, tc.path, tc.body, w.Code, er)
		}
	}
	for _, c := range f.calls {
		if strings.Contains(c, "30s") || strings.Contains(c, "soon") {
			t.Errorf("the core got %q", c)
		}
	}

	// Without the console nothing answers.
	e.s.o.Requests = nil
	if w := e.ipcSend("GET", "/v1/requests", ""); w.Code != http.StatusNotFound {
		t.Errorf("without the admin panel: %d", w.Code)
	}
}
