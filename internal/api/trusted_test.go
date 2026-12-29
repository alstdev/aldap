package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
)

const (
	tokSystem  = "S3CR3T-system-0123456789abcdef012345678"
	tokNotify  = "S3CR3T-notify-0123456789abcdef012345678"
	askID      = "0123456789abcdef0123456789abcdef"
	somePerson = "5f1a7c2e-0c1d-4a55-8f7b-1f2e3d4c5b6a"
)

// withSystems adds the tokens of two trusted systems: one passes answers
// on, the other only reads.
func withSystems(a *config.API) {
	a.Tokens = append(a.Tokens,
		config.APIToken{Name: "messenger", Token: secret.Inline(tokSystem), Scopes: []string{ScopeApprovalsRead, ScopeApprovalsDecide}, AllowCIDRs: []string{"192.0.2.0/24"}},
		config.APIToken{Name: "board", Token: secret.Inline(tokNotify), Scopes: []string{ScopeApprovalsRead}, AllowCIDRs: []string{"192.0.2.0/24"}})
}

func (f *fakeApprovals) ApprovalsChanged() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.changed == nil {
		f.changed = make(chan struct{})
	}
	return f.changed
}

// set replaces the requests of the systems.
func (f *fakeApprovals) set(list ...SystemApproval) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asks = list
	if f.changed != nil {
		close(f.changed)
		f.changed = nil
	}
}

func (f *fakeApprovals) note(call ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(call, " "))
	return f.err
}

func (f *fakeApprovals) SystemApprovals(string) ([]SystemApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asks), f.err
}

func (f *fakeApprovals) SystemAnswer(system, id, person string, d approve.Decision) error {
	return f.note("answer", system, id, person, string(d))
}

func (f *fakeApprovals) SystemWindow(system, profile, person string, open bool) (SystemWindow, error) {
	verb := "close"
	if open {
		verb = "open"
	}
	return SystemWindow{Profile: profile, Title: "CRM", Person: person, Until: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}, f.note(verb, system, profile, person)
}

func (f *fakeApprovals) SystemPair(system, code string) (SystemPerson, error) {
	return SystemPerson{Person: somePerson, Login: "o.koval"}, f.note("pair", system, code)
}

func ask() SystemApproval {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	return SystemApproval{ID: askID, SystemPerson: SystemPerson{Person: somePerson}, Profile: "crm", Title: "CRM", ClientIP: "198.51.100.7", Requested: at, Expires: at.Add(30 * time.Second), Decide: true}
}

// TestSystem_OnlySystems covers TESTING 313 and 314: the answers of people
// are taken from the token of a trusted system alone; neither the scope
// admin, nor the IPC socket, nor a token that only reads passes one on.
func TestSystem_OnlySystems(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withSystems)
	f := &fakeApprovals{}
	e.s.o.Approvals = f
	answer := `{"person":"` + somePerson + `"}`
	calls := [][2]string{
		{"/v1/approvals/" + askID + "/approve", answer},
		{"/v1/approvals/" + askID + "/deny", answer},
		{"/v1/approval-windows", `{"profile":"crm","person":"` + somePerson + `","open":true}`},
	}
	for _, c := range calls {
		for name, tok := range map[string]string{"admin": tokAdmin, "events": tokEvents, "locks": tokLocksW, "a reader": tokNotify, "nobody": ""} {
			w := e.do("POST", c[0], tok, c[1])
			if want := map[bool]int{true: http.StatusUnauthorized, false: http.StatusForbidden}[tok == ""]; w.Code != want {
				t.Errorf("%s with %s: %d %s", c[0], name, w.Code, w.Body.String())
			}
		}
		w := httptest.NewRecorder()
		e.ipc.ServeHTTP(w, request("POST", c[0], "", c[1]))
		if w.Code != http.StatusForbidden || decode[apiError](t, w).Code != "system_only" {
			t.Errorf("%s on the socket: %d %s", c[0], w.Code, w.Body.String())
		}
	}
	// Nor does an administrator connect a system to a person.
	pair := `{"code":"ABCD-EFGH"}`
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request("POST", "/v1/pairings", "", pair))
	for _, w := range []*httptest.ResponseRecorder{w, e.do("POST", "/v1/pairings", tokAdmin, pair)} {
		if w.Code != http.StatusForbidden || decode[apiError](t, w).Code != "system_only" {
			t.Errorf("a code from an administrator: %d %s", w.Code, w.Body.String())
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("a refused call went through: %q", f.calls)
	}
	// The addresses of the token hold for it too.
	r := request("POST", calls[0][0], tokSystem, answer)
	r.RemoteAddr = "203.0.113.5:40000"
	w = httptest.NewRecorder()
	e.api.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || decode[apiError](t, w).Code != "forbidden_source" || len(f.calls) != 0 {
		t.Errorf("from another address: %d %s", w.Code, w.Body.String())
	}
}

// TestSystem_AdminScope: a token that has both scopes in spite of the
// validation of the configuration passes no answers on.
func TestSystem_AdminScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(a *config.API) {
		a.Tokens = append(a.Tokens, config.APIToken{Name: "both", Token: secret.Inline(tokSystem), Scopes: []string{ScopeAdmin, ScopeApprovalsDecide}})
	})
	f := &fakeApprovals{}
	e.s.o.Approvals = f
	if w := e.do("POST", "/v1/approvals/"+askID+"/approve", tokSystem, `{"person":"x"}`); w.Code != http.StatusForbidden || len(f.calls) != 0 {
		t.Errorf("%d %s, %q", w.Code, w.Body.String(), f.calls)
	}
}

// TestSystem_Calls covers TESTING 314 and 350: what each call passes on and
// how it answers.
func TestSystem_Calls(t *testing.T) {
	t.Parallel()
	answer := `{"person":"` + somePerson + `"}`
	for _, tc := range []struct {
		name, path, body string
		err              error
		status           int
		code, call       string
	}{
		{"approve", "/v1/approvals/" + askID + "/approve", answer, nil, http.StatusNoContent, "", "answer messenger " + askID + " " + somePerson + " approved"},
		{"deny", "/v1/approvals/" + askID + "/deny", answer, nil, http.StatusNoContent, "", "answer messenger " + askID + " " + somePerson + " denied"},
		{"not me", "/v1/approvals/" + askID + "/deny", `{"person":"` + somePerson + `","not_me":true}`, nil, http.StatusNoContent, "", "answer messenger " + askID + " " + somePerson + " not_me"},
		{"approve, not me", "/v1/approvals/" + askID + "/approve", `{"person":"` + somePerson + `","not_me":true}`, nil, http.StatusBadRequest, "bad_request", ""},
		{"nobody", "/v1/approvals/" + askID + "/approve", `{}`, nil, http.StatusBadRequest, "bad_request", ""},
		{"no body", "/v1/approvals/" + askID + "/approve", "", nil, http.StatusBadRequest, "bad_request", ""},
		{"an unknown key", "/v1/approvals/" + askID + "/approve", `{"account":"x"}`, nil, http.StatusBadRequest, "bad_request", ""},
		{"another person", "/v1/approvals/" + askID + "/approve", answer, ErrNotPerson, http.StatusForbidden, "wrong_person", "*"},
		{"another application", "/v1/approvals/" + askID + "/approve", answer, ErrNotTaken, http.StatusForbidden, "application_refuses", "*"},
		{"over", "/v1/approvals/" + askID + "/approve", answer, ErrNotFound, http.StatusNotFound, "not_found", "*"},
		{"locked", "/v1/approvals/" + askID + "/approve", answer, ErrStoreLocked, http.StatusServiceUnavailable, "store_locked", "*"},
		{"open", "/v1/approval-windows", `{"profile":"crm","person":"p","open":true}`, nil, http.StatusOK, "", "open messenger crm p"},
		{"close", "/v1/approval-windows", `{"profile":"crm","person":"p","open":false}`, nil, http.StatusNoContent, "", "close messenger crm p"},
		{"no application", "/v1/approval-windows", `{"person":"p","open":true}`, nil, http.StatusBadRequest, "bad_request", ""},
		{"paused", "/v1/approval-windows", `{"profile":"crm","person":"p","open":true}`, ErrApprovalsPaused, http.StatusConflict, "approvals_paused", "*"},
		{"pair", "/v1/pairings", `{"code":"ABCD-EFGH"}`, nil, http.StatusOK, "", "pair messenger ABCD-EFGH"},
		{"no code", "/v1/pairings", `{}`, nil, http.StatusBadRequest, "bad_request", ""},
		{"a bad code", "/v1/pairings", `{"code":"ABCD-EFGH"}`, ErrPairingCode, http.StatusForbidden, "invalid_code", "*"},
		{"no pairing", "/v1/pairings", `{"code":"ABCD-EFGH"}`, ErrNoPairing, http.StatusConflict, "no_pairing", "*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, withSystems)
			f := &fakeApprovals{err: tc.err}
			e.s.o.Approvals = f
			w := e.do("POST", tc.path, tokSystem, tc.body)
			if w.Code != tc.status || tc.code != "" && decode[apiError](t, w).Code != tc.code {
				t.Errorf("%d %s, want %d %s", w.Code, w.Body.String(), tc.status, tc.code)
			}
			if tc.call != "*" && strings.Join(f.calls, "|") != tc.call {
				t.Errorf("passed on %q, want %q", f.calls, tc.call)
			}
			if tc.status >= 400 && strings.Contains(w.Body.String(), somePerson) {
				t.Errorf("the refusal names the person: %s", w.Body.String())
			}
			// Every one of these calls is in the log of events.
			if ev := e.records(events.APICall); len(ev) != 1 || ev[0].Data["token_name"] != "messenger" || strings.Contains(string(ev[0].JSON()), "ABCD") {
				t.Errorf("api_call %+v", ev)
			}
		})
	}
}

// TestSystem_List: a system sees the list of its people, not that of an
// administrator, and its reading leaves no event unless it is refused.
func TestSystem_List(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withSystems)
	f := &fakeApprovals{asks: []SystemApproval{ask()}, list: []Approval{{ID: askID, Account: "o.koval"}}}
	e.s.o.Approvals = f
	w := e.do("GET", "/v1/approvals", tokNotify, "")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var got []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	keys := make([]string, 0, len(got[0]))
	for k := range got[0] {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"client_ip", "decide", "expires", "id", "person", "profile", "requested", "title"}; !slices.Equal(keys, want) {
		t.Errorf("fields %q, want %q", keys, want)
	}
	if n := len(e.records(events.APICall)); n != 0 {
		t.Errorf("%d api_call for a system that reads", n)
	}
	if w := e.do("GET", "/v1/approvals", tokAdmin, ""); !strings.Contains(w.Body.String(), `"account":"o.koval"`) || len(e.records(events.APICall)) != 1 {
		t.Errorf("an administrator: %s", w.Body.String())
	}
	for _, q := range []string{"wait=31", "wait=-1", "wait=x", "wait=1.5"} {
		if w := e.do("GET", "/v1/approvals?"+q, tokNotify, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	f.err = ErrStoreLocked
	if w := e.do("GET", "/v1/approvals", tokNotify, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a locked store: %d", w.Code)
	}
	if n := len(e.records(events.APICall)); n != 6 {
		t.Errorf("%d api_call after five refusals", n)
	}
}

// TestSystem_Wait covers TESTING 314: with wait the answer comes as soon as
// the list changes, or when the time is up; the tag of the list tells a
// change from the same requests.
func TestSystem_Wait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := New(Options{Now: time.Now})
		defer s.cancel()
		f := &fakeApprovals{}
		s.o.Approvals = f
		get := func(query, tag string) (*httptest.ResponseRecorder, time.Duration) {
			w, from := httptest.NewRecorder(), time.Now()
			r := request("GET", "/v1/approvals"+query, "", "")
			if tag != "" {
				r.Header.Set("If-None-Match", tag)
			}
			s.handleApprovals(w, r, &call{auth: s.auth.Load(), system: "messenger"})
			return w, time.Since(from)
		}
		if w, d := get("?wait=20", ""); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" || d != 20*time.Second {
			t.Errorf("nothing came: %d %q after %s", w.Code, w.Body.String(), d)
		}
		go func() {
			time.Sleep(3 * time.Second)
			f.set(ask())
		}()
		w, d := get("?wait=30", "")
		tag := w.Header().Get("ETag")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), askID) || d != 3*time.Second || tag == "" {
			t.Fatalf("a request came: %d %q after %s", w.Code, w.Body.String(), d)
		}
		// Without the tag the request that waits is told at once, with it
		// only a change is news.
		if w, d := get("?wait=30", ""); w.Code != http.StatusOK || d != 0 {
			t.Errorf("the same list: %d after %s", w.Code, d)
		}
		if w, d := get("?wait=5", tag); w.Code != http.StatusNotModified || w.Body.Len() != 0 || d != 5*time.Second {
			t.Errorf("no change: %d %q after %s", w.Code, w.Body.String(), d)
		}
		if w, d := get("", "W/"+tag); w.Code != http.StatusNotModified || d != 0 {
			t.Errorf("no change, no wait: %d after %s", w.Code, d)
		}
		go func() {
			time.Sleep(2 * time.Second)
			f.set()
		}()
		if w, d := get("?wait=30", tag); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" || d != 2*time.Second {
			t.Errorf("the request is over: %d %q after %s", w.Code, w.Body.String(), d)
		}
		if n := s.streams.Load(); n != 0 {
			t.Errorf("%d streams left open", n)
		}
	})
}

// TestSystem_WaitBounds: readers that wait share the limit of open streams,
// a client that leaves frees its place, and the end of the core ends the
// wait.
func TestSystem_WaitBounds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := New(Options{Now: time.Now})
		s.o.Approvals = &fakeApprovals{}
		s.maxStreams.Store(1)
		ctx, leave := context.WithCancelCause(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.handleApprovals(httptest.NewRecorder(), request("GET", "/v1/approvals?wait=30", "", "").WithContext(ctx), &call{auth: s.auth.Load(), system: "messenger"})
		}()
		synctest.Wait()
		w := httptest.NewRecorder()
		s.handleApprovals(w, request("GET", "/v1/approvals?wait=30", "", ""), &call{auth: s.auth.Load(), system: "messenger"})
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "too_many_streams") {
			t.Errorf("one more reader: %d %s", w.Code, w.Body.String())
		}
		leave(errors.New("gone"))
		<-done
		go func() {
			time.Sleep(time.Second)
			s.cancel()
		}()
		from := time.Now()
		w = httptest.NewRecorder()
		s.handleApprovals(w, request("GET", "/v1/approvals?wait=30", "", ""), &call{auth: s.auth.Load(), system: "messenger"})
		if w.Code != http.StatusOK || time.Since(from) != time.Second {
			t.Errorf("the core stops: %d after %s", w.Code, time.Since(from))
		}
	})
}
