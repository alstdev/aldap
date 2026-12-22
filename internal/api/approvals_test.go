package api

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
)

// fakeApprovals are the requests that wait.
type fakeApprovals struct {
	mu   sync.Mutex
	list []Approval
}

func (f *fakeApprovals) Approvals() []Approval {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.list)
}

func (f *fakeApprovals) ApprovalCancel(id string) (Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.list, func(a Approval) bool { return a.ID == id })
	if i < 0 {
		return Approval{}, ErrNotFound
	}
	a := f.list[i]
	f.list = slices.Delete(f.list, i, i+1)
	return a, nil
}

// TestApprovals: the scope admin and the IPC socket see the requests that
// wait and cancel them; no scope but admin does, and nobody finds a call
// that approves one (SPEC §36.3, prohibition 19).
func TestApprovals(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	e := newEnv(t, nil)
	if w := e.do("GET", "/v1/approvals", tokAdmin, ""); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "no_store" {
		t.Errorf("without a store: %d %s", w.Code, w.Body.String())
	}
	f := &fakeApprovals{}
	e.s.o.Approvals = f
	if w := e.do("GET", "/v1/approvals", tokAdmin, ""); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("none wait: %d %s", w.Code, w.Body.String())
	}
	one := func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.list = []Approval{{ID: id, Account: "kate", Profile: "chat", ClientIP: "198.51.100.7", Requested: e.clk.now(), Expires: e.clk.now().Add(30 * time.Second)}}
	}
	one()
	got := decode[[]Approval](t, e.do("GET", "/v1/approvals", tokAdmin, ""))
	if len(got) != 1 || got[0] != f.list[0] {
		t.Errorf("list %+v", got)
	}
	for scope, tok := range map[string]string{ScopeEventsRead: tokEvents, ScopeLocksRead: tokLocksR, ScopeLocksWrite: tokLocksW, ScopeStatusRead: tokStatus} {
		for _, c := range [][2]string{{"GET", "/v1/approvals"}, {"POST", "/v1/approvals/" + id + "/cancel"}} {
			if w := e.do(c[0], c[1], tok, ""); w.Code != http.StatusForbidden {
				t.Errorf("%s %s with %s: %d", c[0], c[1], scope, w.Code)
			}
		}
	}
	// There is no call that approves, whoever asks.
	for _, path := range []string{"/approve", "/decide", "/answer", "/confirm", ""} {
		w := e.do("POST", "/v1/approvals/"+id+path, tokAdmin, `{"decision":"approve"}`)
		e.ipc.ServeHTTP(w, request("POST", "/v1/approvals/"+id+path, "", `{"decision":"approve"}`))
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d", path, w.Code)
		}
	}
	if len(f.Approvals()) != 1 {
		t.Fatal("a refused call ended the request")
	}
	if w := e.do("POST", "/v1/approvals/"+id+"/cancel", tokAdmin, ""); w.Code != http.StatusNoContent {
		t.Fatalf("cancel: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", "/v1/approvals/"+id+"/cancel", tokAdmin, ""); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "not_found" {
		t.Errorf("the second cancel: %d %s", w.Code, w.Body.String())
	}
	if len(e.records(events.APICall)) == 0 {
		t.Error("the cancel left no trace")
	}
}
