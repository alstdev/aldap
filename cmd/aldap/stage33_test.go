package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/webapi"
)

// coreIPC is the API of the core of p on the IPC socket, as aldapctl
// reaches it on the host.
func coreIPC(t *testing.T, p *panelRun) http.Handler {
	t.Helper()
	srv := api.New(apiOptions(p.r.d, p.ctl, nil))
	if err := srv.Configure(p.r.d.cfg.API, p.r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	return srv.IPCHandler()
}

// errorCode is the code of an answer of the API, "" for a success.
func errorCode(status int, body string) string {
	if status < 400 {
		return ""
	}
	_, code, _ := strings.Cut(body, `"code":"`)
	code, _, _ = strings.Cut(code, `"`)
	return code
}

// TestStage33_ConsoleAppsCore is TESTING.md 263 through the daemon: the
// core (aldapctl app add, set, password, delete, export) refuses what the
// console refuses, with the same code; the technical password is given
// once and is in no event; the exported table merged into the file passes
// aldap check.
func TestStage33_ConsoleAppsCore(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	p := startPanel(t, "vault", fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr))
	p.serveReloads(t)
	em := p.rescue(t)
	core := coreIPC(t, p)

	// The same refusals as the console, value by value.
	for _, tc := range []struct {
		name string
		edit func(*webapi.AppRequest)
		code string
	}{
		{"a name of the file", func(r *webapi.AppRequest) { r.Name = "app" }, "exists"},
		{"a bad name", func(r *webapi.AppRequest) { r.Name = "Help Desk" }, "bad_request"},
		{"an address outside console_listen", func(r *webapi.AppRequest) { r.Listen = p.r.ldapsAddr }, "bad_request"},
		{"every attribute", func(r *webapi.AppRequest) { r.Attrs = []string{"*"} }, "bad_request"},
		{"no technical login", func(r *webapi.AppRequest) { r.BindDN = "" }, "bad_request"},
		{"a bad filter", func(r *webapi.AppRequest) { r.Filter = "(uid=" }, "bad_request"},
	} {
		req := helpdeskRequest(addr)
		tc.edit(&req)
		cs, cb := p.do(t, http.MethodPost, "apps", em, req, nil)
		ks, kb := ipcCall(t, core, http.MethodPost, "/v1/profiles", req, nil)
		if cs != ks || errorCode(cs, cb) != tc.code || errorCode(ks, kb) != tc.code {
			t.Errorf("%s: console %d %s, core %d %s, want %s", tc.name, cs, cb, ks, kb, tc.code)
		}
	}

	req := helpdeskRequest(addr)
	var created api.AppPassword
	status, body := ipcCall(t, core, http.MethodPost, "/v1/profiles", req, &created)
	want(t, "create", status, body, http.StatusCreated, "")
	if len(created.Password) < 32 || created.Name != "helpdesk" || created.BindDN != req.BindDN {
		t.Fatalf("created: %+v", created)
	}
	if err := p.consoleBind(t, addr, req.BindDN, created.Password); err != nil {
		t.Fatalf("bind with the technical password: %v", err)
	}
	status, body = ipcCall(t, core, http.MethodPost, "/v1/profiles", req, nil)
	want(t, "the same name again", status, body, http.StatusConflict, "exists")

	// A change keeps the values it does not give.
	title := "Service desk"
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{Title: &title}, nil)
	want(t, "set the title", status, body, http.StatusNoContent, "")
	prof := p.ctl.daemon().cfg.Profiles["helpdesk"]
	if prof == nil || prof.Title != title || prof.Origin("title") != config.OriginConsole || prof.ClientBind.DN != req.BindDN {
		t.Fatalf("after the change: %+v", prof)
	}
	bad := "not a DN"
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{Group: &bad}, nil)
	cs, cb := p.do(t, http.MethodPut, "apps/helpdesk", em, webapi.AppRequest{Title: title, DataLocation: "own", Listen: addr, Base: req.Base, Group: bad, Attrs: req.Attrs, BindDN: req.BindDN}, nil)
	if status != cs || errorCode(status, body) != "bad_request" || errorCode(cs, cb) != "bad_request" {
		t.Errorf("an invalid group: core %d %s, console %d %s", status, body, cs, cb)
	}
	mode := "per_profile"
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{Password: &mode}, nil)
	want(t, "passwords of an application of the admin panel", status, body, http.StatusBadRequest, "bad_request")

	// A reissue stops the old password at once.
	var again api.AppPassword
	status, body = ipcCall(t, core, http.MethodPost, "/v1/profiles/helpdesk/password", nil, &again)
	want(t, "reissue", status, body, http.StatusOK, "")
	if again.Password == created.Password || len(again.Password) < 32 {
		t.Fatalf("reissued: %+v", again)
	}
	if err := p.consoleBind(t, addr, req.BindDN, created.Password); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("the old password after a reissue: %v", err)
	}
	status, body = ipcCall(t, core, http.MethodPost, "/v1/profiles/app/password", nil, nil)
	want(t, "reissue of a file application", status, body, http.StatusBadRequest, "bad_request")

	// The exported table passes aldap check in the file, moved as
	// docs/aldapctl.md says: with a new password, and its address no
	// longer in console_listen.
	var export api.AppExport
	status, body = ipcCall(t, core, http.MethodGet, "/v1/profiles/helpdesk/toml", nil, &export)
	want(t, "export", status, body, http.StatusOK, "")
	if !strings.Contains(export.TOML, "[profile.helpdesk]") || strings.Contains(export.TOML, again.Password) || strings.Contains(export.TOML, "argon2") {
		t.Fatalf("export: %s", export.TOML)
	}
	file, err := os.ReadFile(p.r.path)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "helpdesk.pw")
	if err := os.WriteFile(pwFile, []byte("Moved-App-Pw-4c7e1a9b3f6d2e8a05b1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	merged := filepath.Join(dir, "aldap.toml")
	listen := fmt.Sprintf("console_listen = [%q]\n", addr)
	if !strings.Contains(string(file), listen) {
		t.Fatalf("the file has no %s", listen)
	}
	text := strings.Replace(string(file), listen, "", 1) + "\n" + export.TOML + fmt.Sprintf("client_bind.password_file = %q\n", pwFile)
	if err := os.WriteFile(merged, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := runCheck([]string{"--config", merged}, &out, &errb); code != 0 {
		t.Fatalf("aldap check of the file with the exported table: %d\n%s%s", code, out.String(), errb.String())
	}

	// The technical password is in no event.
	for _, rec := range p.events("", nil) {
		raw := string(rec.JSON())
		if strings.Contains(raw, created.Password) || strings.Contains(raw, again.Password) {
			t.Fatalf("a technical password in an event: %s", raw)
		}
	}
	calls := p.events(events.APICall, func(r events.Record) bool { return r.Data["token_name"] == "ipc" })
	if len(calls) == 0 {
		t.Error("no api_call names ipc")
	}

	// Without console_apps the core refuses like the console and names
	// the key.
	p.reloadFile(t, func(s string) string { return strings.Replace(s, "console_apps = true\n", "", 1) })
	for _, c := range []struct{ method, core, console string }{
		{http.MethodPost, "/v1/profiles", "apps"},
		{http.MethodPatch, "/v1/profiles/helpdesk", ""},
		{http.MethodPost, "/v1/profiles/helpdesk/password", "apps/helpdesk/password"},
		{http.MethodDelete, "/v1/profiles/helpdesk", "apps/helpdesk"},
	} {
		var in any
		switch c.method {
		case http.MethodPost:
			if c.core == "/v1/profiles" {
				in = helpdeskRequest(addr)
			}
		case http.MethodPatch:
			in = api.AppPatch{Title: &title}
		}
		status, body := ipcCall(t, core, c.method, c.core, in, nil)
		want(t, c.method+" "+c.core+" without console_apps", status, body, http.StatusForbidden, "not_allowed")
		if !strings.Contains(body, "console_apps") {
			t.Errorf("%s %s: the refusal does not name the key: %s", c.method, c.core, body)
		}
		if c.console != "" {
			cs, cb := p.do(t, c.method, c.console, em, in, nil)
			if cs != status || errorCode(cs, cb) != "not_allowed" {
				t.Errorf("%s %s: console %d %s", c.method, c.console, cs, cb)
			}
		}
	}

	// console_read_only wins over console_apps, in the core as in the
	// console; with the permission back the application is deleted.
	p.reloadFile(t, func(s string) string {
		return strings.Replace(s, "[web.admin]\n", "[web.admin]\nconsole_apps = true\nconsole_read_only = true\n", 1)
	})
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{Title: &title}, nil)
	want(t, "change with console_read_only", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, "console_read_only") {
		t.Errorf("the refusal does not name console_read_only: %s", body)
	}
	p.reloadFile(t, func(s string) string { return strings.Replace(s, "console_read_only = true\n", "", 1) })
	// A connection opened before the deletion serves nothing after it.
	open, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(p.r.tlsConfig(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	open.SetTimeout(5 * time.Second)
	if err := open.Bind(req.BindDN, again.Password); err != nil {
		t.Fatalf("bind before the deletion: %v", err)
	}
	status, body = ipcCall(t, core, http.MethodDelete, "/v1/profiles/helpdesk", nil, nil)
	want(t, "delete", status, body, http.StatusNoContent, "")
	if err := p.consoleBind(t, addr, req.BindDN, again.Password); err == nil {
		t.Fatal("a deleted application serves")
	}
	if err := open.Bind(req.BindDN, again.Password); err == nil {
		t.Fatal("a deleted application serves on a connection opened before")
	}
	status, body = ipcCall(t, core, http.MethodGet, "/v1/profiles/helpdesk/toml", nil, nil)
	want(t, "export of a deleted application", status, body, http.StatusNotFound, "not_found")
}

// TestStage33_EditFileAppCore: aldapctl app set over an application of
// the file with console = "edit" changes the values it gives and keeps
// the others; reset returns them to the file; the values of the file
// itself are refused.
func TestStage33_EditFileAppCore(t *testing.T) {
	p := startPanelApp(t, "vault", "", "console = \"edit\"\n")
	p.serveReloads(t)
	core := coreIPC(t, p)
	title, group := "Wiki", "CN=Wiki,OU=Groups,DC=test,DC=aldap"
	status, body := ipcCall(t, core, http.MethodPatch, "/v1/profiles/app", api.AppPatch{Title: &title}, nil)
	want(t, "title", status, body, http.StatusNoContent, "")
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/app", api.AppPatch{Group: &group}, nil)
	want(t, "group", status, body, http.StatusNoContent, "")
	prof := p.ctl.daemon().cfg.Profiles["app"]
	if prof.Title != title || !strings.Contains(prof.Filter, "(memberOf="+group+")") || prof.Origin("title") != config.OriginConsole {
		t.Fatalf("after two changes: %q %q", prof.Title, prof.Filter)
	}
	base := "OU=Other,DC=test,DC=aldap"
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/app", api.AppPatch{Base: &base}, nil)
	want(t, "a value of the file", status, body, http.StatusBadRequest, "bad_request")
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/app", api.AppPatch{Reset: true}, nil)
	want(t, "reset", status, body, http.StatusNoContent, "")
	if prof := p.ctl.daemon().cfg.Profiles["app"]; prof.Title == title || prof.Origin("title") == config.OriginConsole || strings.Contains(prof.Filter, group) {
		t.Fatalf("after reset: %q %q", prof.Title, prof.Filter)
	}
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/nothing", api.AppPatch{Title: &title}, nil)
	want(t, "an unknown application", status, body, http.StatusNotFound, "not_found")

	// Without console = "edit" the core refuses like the console.
	p.reloadFile(t, func(s string) string { return strings.Replace(s, "console = \"edit\"\n", "", 1) })
	status, body = ipcCall(t, core, http.MethodPatch, "/v1/profiles/app", api.AppPatch{Title: &title}, nil)
	want(t, "without console = edit", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, `profile.app.console = \"edit\"`) {
		t.Errorf("the refusal does not name the key: %s", body)
	}
}

// TestStage33_AdminLinkIPC is TESTING.md 264 through the daemon: the link
// created on the IPC socket works on the link page of the console; the
// events name ipc; a revoked link no longer works.
func TestStage33_AdminLinkIPC(t *testing.T) {
	p := startPanel(t, "vault", "")
	core := coreIPC(t, p)
	var l api.UserLink
	status, body := ipcCall(t, core, http.MethodPost, "/v1/admins/alice.adams/link", nil, &l)
	want(t, "link", status, body, http.StatusCreated, "")
	if l.Code == "" || l.Purpose != "console" {
		t.Fatalf("link: %+v", l)
	}
	check := func() int {
		t.Helper()
		status, _ := p.call(t, http.MethodPost, "/v1/web/admin/link/check", webCall{body: webapi.LinkRequest{Username: "alice.adams", Link: l.Code}})
		return status
	}
	if s := check(); s != http.StatusOK {
		t.Fatalf("the link on the link page of the admin panel: %d", s)
	}
	waitFor(t, func() bool {
		return len(p.events(events.PasswordLinkCreated, func(r events.Record) bool { return r.Data["by"] == "ipc" })) == 1
	})
	status, body = ipcCall(t, core, http.MethodDelete, "/v1/admins/alice.adams/link", nil, nil)
	want(t, "revoke", status, body, http.StatusNoContent, "")
	if s := check(); s == http.StatusOK {
		t.Fatal("a revoked link works")
	}
	waitFor(t, func() bool {
		return len(p.events(events.PasswordLinkRevoked, func(r events.Record) bool { return r.Data["by"] == "ipc" })) == 1
	})
	status, body = ipcCall(t, core, http.MethodDelete, "/v1/admins/alice.adams/link", nil, nil)
	want(t, "revoke again", status, body, http.StatusNotFound, "not_found")
	status, body = ipcCall(t, core, http.MethodPost, "/v1/admins/nobody/link", nil, nil)
	want(t, "an account without a role", status, body, http.StatusNotFound, "not_found")
	for _, rec := range p.events("", nil) {
		if strings.Contains(string(rec.JSON()), l.Code) {
			t.Fatalf("the code in an event: %s", rec.JSON())
		}
	}
}
