package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// appSecret is the technical password the fake gives; it must leave the
// API in the answer only.
const appSecret = "Tech-Pw-7f3a9c1e5b2d8046aa91c3e7f05b6d24"

// fakeApps records the calls of the applications of the console.
type fakeApps struct {
	by    []string
	patch AppPatch
	req   AppRequest
	err   error
}

func (f *fakeApps) CreateApp(_ context.Context, req AppRequest, by, _ string) (AppPassword, error) {
	f.by, f.req = append(f.by, by), req
	if f.err != nil {
		return AppPassword{}, f.err
	}
	return AppPassword{Name: req.Name, BindDN: req.BindDN, Password: appSecret}, nil
}

func (f *fakeApps) PatchApp(_ context.Context, _ string, req AppPatch, by, _ string) error {
	f.by, f.patch = append(f.by, by), req
	return f.err
}

func (f *fakeApps) DeleteApp(_ context.Context, _, by, _ string) error {
	f.by = append(f.by, by)
	return f.err
}

func (f *fakeApps) ReissueApp(_ context.Context, name, by, _ string) (AppPassword, error) {
	f.by = append(f.by, by)
	if f.err != nil {
		return AppPassword{}, f.err
	}
	return AppPassword{Name: name, BindDN: "cn=app,dc=example,dc=org", Password: appSecret}, nil
}

func (f *fakeApps) ExportApp(name string) (AppExport, error) {
	if f.err != nil {
		return AppExport{}, f.err
	}
	return AppExport{Name: name, TOML: "[profile." + name + "]\n"}, nil
}

func (e *env) ipcBody(method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request(method, path, "", body))
	return w
}

// TestConsoleApps_Routes: the applications of the console over TCP with
// an admin token and over the IPC socket; the caller is named; the
// technical password is in the answer only, never cached and in no
// event.
func TestConsoleApps_Routes(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeApps{}
	e.s.o.Apps = f

	w := e.do("POST", "/v1/profiles", tokAdmin, `{"name":" crm ","title":"CRM","listen":"127.0.0.1:3890","base":"dc=example,dc=org","attrs":["cn"],"bind_dn":"cn=crm,dc=example,dc=org"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	if got := decode[AppPassword](t, w); got.Password != appSecret || got.Name != "crm" {
		t.Errorf("create answer %+v", got)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("create Cache-Control = %q", cc)
	}
	w = e.ipcBody("POST", "/v1/profiles/crm/password", "")
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reissue: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
	if w = e.do("PATCH", "/v1/profiles/crm", tokAdmin, `{"title":"New CRM","attrs":["cn","mail"]}`); w.Code != http.StatusNoContent {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	if f.patch.Title == nil || *f.patch.Title != "New CRM" || f.patch.Attrs == nil || len(*f.patch.Attrs) != 2 || f.patch.Listen != nil {
		t.Errorf("patch request %+v", f.patch)
	}
	w = e.do("GET", "/v1/profiles/crm/toml", tokAdmin, "")
	if got := decode[AppExport](t, w); w.Code != http.StatusOK || got.TOML != "[profile.crm]\n" {
		t.Errorf("export: %d %+v", w.Code, got)
	}
	if w = e.ipcBody("DELETE", "/v1/profiles/crm", ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if want := []string{"t-admin", "ipc", "t-admin", "ipc"}; strings.Join(f.by, ",") != strings.Join(want, ",") {
		t.Errorf("callers %v, want %v", f.by, want)
	}
	calls := e.records(events.APICall)
	if len(calls) != 5 {
		t.Fatalf("api_call events: %d, want 5", len(calls))
	}
	for _, r := range e.bus.Since(0, 0) {
		if strings.Contains(string(r.JSON()), appSecret) {
			t.Fatalf("the technical password in an event: %s", r.JSON())
		}
	}
	schematest.Check(t, e.bus.Since(0, 0)...)
}

// TestConsoleApps_Refusals: the refusals of the controller reach the
// client with their code; a request is checked before it is passed on.
func TestConsoleApps_Refusals(t *testing.T) {
	e := newEnv(t, nil)
	if w := e.do("POST", "/v1/profiles", tokAdmin, `{"name":"crm"}`); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "no_store" {
		t.Errorf("without the controller: %d %s", w.Code, w.Body.String())
	}
	f := &fakeApps{}
	e.s.o.Apps = f
	for _, tc := range []struct {
		name         string
		method, path string
		body         string
		err          error
		code         int
		want         string
	}{
		{"not_allowed", "POST", "/v1/profiles", `{"name":"crm"}`, fmt.Errorf("%w: [web.admin] console_read_only = true", ErrNotAllowed), http.StatusForbidden, "not_allowed"},
		{"exists", "POST", "/v1/profiles", `{"name":"crm"}`, ErrExists, http.StatusConflict, "exists"},
		{"bad_value", "PATCH", "/v1/profiles/crm", `{"listen":"x"}`, ErrBadRequest, http.StatusBadRequest, "bad_request"},
		{"unknown", "DELETE", "/v1/profiles/none", "", ErrNotFound, http.StatusNotFound, "not_found"},
		{"locked", "POST", "/v1/profiles/crm/password", "", ErrStoreLocked, http.StatusServiceUnavailable, "store_locked"},
		{"reload_failed", "GET", "/v1/profiles/crm/toml", "", ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		{"empty_patch", "PATCH", "/v1/profiles/crm", `{}`, nil, http.StatusBadRequest, "bad_request"},
		{"unknown_field", "PATCH", "/v1/profiles/crm", `{"secret":"x"}`, nil, http.StatusBadRequest, "bad_request"},
		{"no_body", "POST", "/v1/profiles", "", nil, http.StatusBadRequest, "bad_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.err, f.by = tc.err, nil
			w := e.do(tc.method, tc.path, tokAdmin, tc.body)
			if er := decode[apiError](t, w); w.Code != tc.code || er.Code != tc.want {
				t.Errorf("%d %+v, want %d %s", w.Code, er, tc.code, tc.want)
			}
			if tc.err == nil && len(f.by) != 0 {
				t.Error("a refused request reached the controller")
			}
		})
	}
	// A token without admin never reaches the controller.
	f.err, f.by = nil, nil
	if w := e.do("POST", "/v1/profiles", tokEvents, `{"name":"crm"}`); w.Code != http.StatusForbidden || len(f.by) != 0 {
		t.Errorf("events:read: %d, calls %v", w.Code, f.by)
	}
}

// fakeAdminLinks records the calls of the links of administrators.
type fakeAdminLinks struct {
	by  []string
	err error
}

func (f *fakeAdminLinks) AdminLink(_ context.Context, account, by string) (UserLink, error) {
	f.by = append(f.by, by)
	if f.err != nil {
		return UserLink{}, f.err
	}
	return UserLink{Account: account, Code: "LinkCode-5d1e8a2f7c39", Purpose: "console", Expires: time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)}, nil
}

func (f *fakeAdminLinks) AdminLinkRevoke(_ context.Context, _, by string) error {
	f.by = append(f.by, by)
	return f.err
}

// TestAdminLinks_IPCOnly is TESTING.md 264 at the API: the link of an
// administrator is created and revoked on the IPC socket only, the
// controller is called by ipc, and no token opens it over TCP, admin
// included.
func TestAdminLinks_IPCOnly(t *testing.T) {
	e := newEnv(t, nil)
	if w := e.ipcDo("POST", "/v1/admins/alice/link"); w.Code != http.StatusNotFound {
		t.Errorf("without the controller: %d", w.Code)
	}
	f := &fakeAdminLinks{}
	e.s.o.AdminLinks = f
	w := e.ipcDo("POST", "/v1/admins/alice/link")
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %q %s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}
	if got := decode[UserLink](t, w); got.Code == "" || got.Account != "alice" {
		t.Errorf("answer %+v", got)
	}
	if w := e.ipcDo("DELETE", "/v1/admins/alice/link"); w.Code != http.StatusNoContent {
		t.Errorf("revoke: %d", w.Code)
	}
	f.err = fmt.Errorf("link of %q: %w", "alice", ErrNotFound)
	if w := e.ipcDo("DELETE", "/v1/admins/alice/link"); w.Code != http.StatusNotFound {
		t.Errorf("revoke without a link: %d", w.Code)
	}
	f.err = nil
	calls := len(f.by)
	for _, m := range []string{"POST", "DELETE"} {
		for _, tok := range []string{tokAdmin, tokEvents} {
			w := e.do(m, "/v1/admins/alice/link", tok, "")
			if er := decode[apiError](t, w); w.Code != http.StatusForbidden || er.Code != "ipc_only" {
				t.Errorf("%s over TCP: %d %+v", m, w.Code, er)
			}
		}
	}
	if len(f.by) != calls {
		t.Error("a call over TCP reached the controller")
	}
	for _, by := range f.by {
		if by != "ipc" {
			t.Errorf("caller %q, want ipc", by)
		}
	}
	for _, r := range e.records(events.APICall) {
		if strings.Contains(string(r.JSON()), "LinkCode-") {
			t.Fatalf("the code in an event: %s", r.JSON())
		}
	}
}
