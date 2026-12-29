package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
)

// fakeDrafts answers the drafts and the values of the console as the
// daemon does.
type fakeDrafts struct {
	mu    sync.Mutex
	calls []string
	// fail is the error every call returns, nil for none.
	fail error
}

func (f *fakeDrafts) note(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
	return f.fail
}

func (f *fakeDrafts) DraftList() ([]DraftView, error) {
	if err := f.note("list"); err != nil {
		return nil, err
	}
	return nil, nil
}

func (f *fakeDrafts) DraftShow(account string) (DraftView, error) {
	if err := f.note("show " + account); err != nil {
		return DraftView{}, err
	}
	if account != "alice" {
		return DraftView{}, fmt.Errorf("draft: %w", ErrNotFound)
	}
	changed := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return DraftView{Exists: true, Account: "acct-1", Name: "alice", Changes: 1, Changed: &changed,
		Entries: []DraftEntry{{Key: "upstream.ad.bind_password", Type: "secret", Secret: true, Critical: true}},
		Errors:  []config.Issue{{Path: "ratelimit.ip.window", Msg: "must be at least 1s"}}}, nil
}

func (f *fakeDrafts) DraftDelete(account, by string) error {
	return f.note("delete " + account + " " + by)
}

func (f *fakeDrafts) ConsoleValues() ([]ConsoleValue, error) {
	if err := f.note("values"); err != nil {
		return nil, err
	}
	return nil, nil
}

func (f *fakeDrafts) ResetConsoleValues(req ResetRequest, by string) (ResetResult, error) {
	if err := f.note(fmt.Sprintf("reset %v %v %s", req.Keys, req.All, by)); err != nil {
		return ResetResult{}, err
	}
	if req.All {
		return ResetResult{}, nil
	}
	return ResetResult{Keys: req.Keys}, nil
}

// TestDrafts_IPCOnly is TESTING.md 268 for the drafts and the values of
// the console: they work on the IPC socket only; over TCP no token, admin
// included, opens them, and the core is not asked.
func TestDrafts_IPCOnly(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeDrafts{}
	e.s.o.Drafts = f
	calls := []struct{ method, path, body, want string }{
		{"GET", "/v1/drafts", "", "[]"},
		{"GET", "/v1/drafts/alice", "", `"secret":true`},
		{"DELETE", "/v1/drafts/alice", "", ""},
		{"GET", "/v1/console/values", "", "[]"},
		{"POST", "/v1/console/values/reset", `{"keys":[" ratelimit.ip.window ",""]}`, `{"keys":["ratelimit.ip.window"]}`},
		{"POST", "/v1/console/values/reset", `{"all":true}`, `{"keys":[]}`},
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
		if w.Code != http.StatusOK && w.Code != http.StatusNoContent || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("IPC %s %s: %d %s", c.method, c.path, w.Code, w.Body.String())
		}
	}
	want := []string{"list", "show alice", "delete alice ipc", "values", "reset [ratelimit.ip.window] false ipc", "reset [] true ipc"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls: %v", f.calls)
	}
}

// TestDrafts_Answers: the errors of the drafts select the answer; a reset
// that names both keys and all, or neither, is refused before the core.
func TestDrafts_Answers(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeDrafts{}
	e.s.o.Drafts = f
	for _, tc := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"GET", "/v1/drafts/bob", "", http.StatusNotFound, "not_found"},
		{"POST", "/v1/console/values/reset", `{}`, http.StatusBadRequest, "bad_request"},
		{"POST", "/v1/console/values/reset", `{"keys":[" "]}`, http.StatusBadRequest, "bad_request"},
		{"POST", "/v1/console/values/reset", `{"keys":["a.b"],"all":true}`, http.StatusBadRequest, "bad_request"},
	} {
		w := e.ipcSend(tc.method, tc.path, tc.body)
		if er := decode[apiError](t, w); w.Code != tc.status || er.Code != tc.code {
			t.Errorf("%s %s %s: %d %+v", tc.method, tc.path, tc.body, w.Code, er)
		}
	}
	if strings.Contains(strings.Join(f.calls, "|"), "reset") {
		t.Errorf("the core got a bad reset: %v", f.calls)
	}

	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrDraftChanged, http.StatusConflict, "draft_changed"},
		{ErrDraftDiverged, http.StatusConflict, "draft_diverged"},
		{ErrDraftInvalid, http.StatusConflict, "draft_invalid"},
		{ErrChangeRequired, http.StatusConflict, "change_required"},
		{ErrNoStore, http.StatusNotFound, "no_store"},
		{ErrStoreLocked, 0, ""},
		{errors.Join(ErrAmbiguous, errors.New("two drafts")), http.StatusConflict, "ambiguous"},
	} {
		f.fail = tc.err
		for _, c := range []struct{ method, path, body string }{
			{"GET", "/v1/drafts", ""}, {"GET", "/v1/drafts/alice", ""}, {"DELETE", "/v1/drafts/alice", ""},
			{"GET", "/v1/console/values", ""}, {"POST", "/v1/console/values/reset", `{"all":true}`},
		} {
			w := e.ipcSend(c.method, c.path, c.body)
			er := decode[apiError](t, w)
			if tc.status == 0 {
				if w.Code < 400 {
					t.Errorf("%v %s %s: %d", tc.err, c.method, c.path, w.Code)
				}
				continue
			}
			if w.Code != tc.status || er.Code != tc.code {
				t.Errorf("%v %s %s: %d %+v", tc.err, c.method, c.path, w.Code, er)
			}
		}
	}

	// Without the store of the console nothing answers.
	e.s.o.Drafts = nil
	for _, p := range []string{"/v1/drafts", "/v1/drafts/alice", "/v1/console/values"} {
		if w := e.ipcSend("GET", p, ""); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "no_store" {
			t.Errorf("without the store %s: %d", p, w.Code)
		}
	}
	if w := e.ipcSend("DELETE", "/v1/drafts/alice", ""); w.Code != http.StatusNotFound {
		t.Errorf("delete without the store: %d", w.Code)
	}
	if w := e.ipcSend("POST", "/v1/console/values/reset", `{"all":true}`); w.Code != http.StatusNotFound {
		t.Errorf("reset without the store: %d", w.Code)
	}
}
