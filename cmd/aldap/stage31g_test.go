package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// TestStage31g_StoredWithoutPermission is TESTING.md 233 for the groups of
// settings and the end of the transition period: the values the console
// saved earlier stay in the store but do not apply while the file does
// not allow the console to change them; every change through the console
// and through /v1 (aldapctl) is refused with the key that would allow it;
// with the permission the same values apply again (SPEC §32.11).
func TestStage31g_StoredWithoutPermission(t *testing.T) {
	p := startPanel(t, "vault", "")
	v := p.r.d.state.vault
	minLen, org, ttl, controllerName := 30, "Stored Org", 2*time.Hour, "Stored Controller"
	stored := []error{
		v.pw.SetPolicyOverride(vault.PolicyOverride{MinLength: &minLen}),
		v.pw.SetPageOverride(vault.PageOverride{OrgName: &org}),
		v.twofa.SetLinkTTL(ttl),
		v.pw.SetTransition("app", time.Now().Add(-time.Hour)),
		v.priv.SetTermsOverride(privacy.TermsOverride{ControllerName: &controllerName}),
	}
	_, draftErr := v.priv.SetDraft(privacy.Texts{Intro: privacy.Lang{EN: "Saved intro", UK: "Збережений вступ"}})
	for i, err := range append(stored, draftErr) {
		if err != nil {
			t.Fatalf("stored value %d: %v", i, err)
		}
	}
	srv := api.New(apiOptions(p.r.d, p.ctl, nil))
	if err := srv.Configure(p.r.d.cfg.API, p.r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	sock := srv.IPCHandler()
	em := p.rescue(t)

	// Shown as kept, not in force.
	var core, console webapi.Settings
	status, body := ipcCall(t, sock, http.MethodGet, "/v1/settings", nil, &core)
	want(t, "core settings", status, body, http.StatusOK, "")
	status, body = p.do(t, http.MethodGet, "settings", em, nil, &console)
	want(t, "admin panel settings", status, body, http.StatusOK, "")
	for name, s := range map[string]webapi.Settings{"core": core, "console": console} {
		if len(s.Editable) != 0 || s.Policy.Effective.MinLength == minLen || *s.Policy.Stored.MinLength != minLen ||
			s.Page.Effective.OrgName == org || *s.Page.Stored.OrgName != org || s.Link.EffectiveS != s.Link.ConfiguredS ||
			s.Link.StoredS == nil || s.Privacy.Effective.ControllerName == controllerName || *s.Privacy.Stored.ControllerName != controllerName {
			t.Fatalf("%s: stored values without permission: %s", name, body)
		}
	}
	if pol, err := v.pw.Policy(); err != nil || pol.MinLength == minLen {
		t.Fatalf("the stored policy applies: %+v %v", pol, err)
	}
	if got := v.pw.Transition("app", time.Time{}); !got.IsZero() {
		t.Fatalf("the stored end of the transition period applies: %v", got)
	}
	if terms := v.privacyTerms(p.r.d.cfg); terms.ControllerName == controllerName {
		t.Fatal("the stored name of the controller applies")
	}

	// The same set saved again changes nothing and is not refused.
	same := webapi.SettingsRequest{Policy: &core.Policy.Stored, Page: &core.Page.Stored, LinkTTLS: core.Link.StoredS, Privacy: &core.Privacy.Stored}
	status, body = p.do(t, http.MethodPut, "settings", em, same, nil)
	want(t, "console: the same values", status, body, http.StatusOK, "")

	// Any change is refused, naming the key of the file.
	minLen2 := 14
	change := same
	change.Policy = &vault.PolicyOverride{MinLength: &minLen2}
	status, body = ipcCall(t, sock, http.MethodPut, "/v1/settings", change, nil)
	want(t, "core: a change of the policy", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, `console_edit with \"policy\"`) {
		t.Errorf("the refusal does not name the key: %s", body)
	}
	status, body = p.do(t, http.MethodPut, "settings", em, change, nil)
	want(t, "console: a change of the policy", status, body, http.StatusForbidden, "not_allowed")
	reset := same
	reset.LinkTTLS = nil
	status, body = p.do(t, http.MethodPut, "settings", em, reset, nil)
	want(t, "console: the link lifetime back to the file", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, `\"link\"`) {
		t.Errorf("the refusal does not name the group: %s", body)
	}
	if got, _ := v.pw.PolicyOverride(); *got.MinLength != minLen {
		t.Fatalf("a refused change was stored: %+v", got)
	}
	if n := len(p.events(events.SettingsChanged, nil)); n != 0 {
		t.Fatalf("%d settings_changed for refused changes", n)
	}

	// The end of the transition period: profile.app.console = "edit".
	until := time.Now().Add(24 * time.Hour)
	status, body = p.do(t, http.MethodPut, "apps/app/transition", em, webapi.TransitionRequest{Until: &until}, nil)
	want(t, "console: transition", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, `profile.app.console = \"edit\"`) {
		t.Errorf("the refusal does not name the key: %s", body)
	}
	status, body = ipcCall(t, sock, http.MethodPut, "/v1/profiles/app/transition", api.TransitionRequest{Until: &until}, nil)
	want(t, "core: transition", status, body, http.StatusForbidden, "not_allowed")
	status, body = ipcCall(t, sock, http.MethodDelete, "/v1/profiles/app/transition", nil, nil)
	want(t, "core: transition back to the file", status, body, http.StatusForbidden, "not_allowed")
	status, body = ipcCall(t, sock, http.MethodPut, "/v1/profiles/nothing/transition", api.TransitionRequest{Until: &until}, nil)
	want(t, "core: transition of an unknown application", status, body, http.StatusNotFound, "not_found")

	// The notice: the texts are shown, not changed; a version is
	// published with the default texts.
	var notice api.PrivacyNotice
	status, body = p.do(t, http.MethodGet, "privacy/notice", em, nil, &notice)
	want(t, "notice", status, body, http.StatusOK, "")
	if !notice.Fixed || notice.Saved == nil || notice.Saved.Intro.EN != "Saved intro" || notice.Draft != (privacy.Texts{}) {
		t.Fatalf("notice without the group privacy: %s", body)
	}
	status, body = p.do(t, http.MethodPut, "privacy/notice", em, privacy.Texts{Intro: privacy.Lang{EN: "New intro", UK: "Новий вступ"}}, nil)
	want(t, "console: notice texts", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, `console_edit with \"privacy\"`) {
		t.Errorf("the refusal does not name the key: %s", body)
	}

	// With the permissions the same values apply.
	p.r.reloadWith(t, func(s string) string {
		s = strings.Replace(s, "[web.admin]\n", "[web.admin]\n"+consoleEdit, 1)
		return strings.Replace(s, "[profile.app]\n", "[profile.app]\nconsole = \"edit\"\n", 1)
	})
	if pol, err := v.pw.Policy(); err != nil || pol.MinLength != minLen {
		t.Fatalf("with console_edit the stored policy does not apply: %+v %v", pol, err)
	}
	if got := v.pw.Transition("app", time.Time{}); got.IsZero() {
		t.Fatal("with console = edit the stored end of the transition period does not apply")
	}
	if terms := v.privacyTerms(p.r.d.cfg); terms.ControllerName != controllerName {
		t.Fatal("with console_edit the stored name of the controller does not apply")
	}
	s, err := p.r.controller().Settings()
	if err != nil || len(s.Editable) != 5 || s.Page.Effective.OrgName != org || s.Link.EffectiveS != int64(ttl/time.Second) {
		t.Fatalf("settings with console_edit: %+v %v", s, err)
	}
}

// TestStage31g_ReadOnly: console_read_only = true wins over every
// permission; the refusal names it.
func TestStage31g_ReadOnly(t *testing.T) {
	p := startPanelApp(t, "vault", consoleEdit+"console_read_only = true\n", "console = \"edit\"\n")
	v := p.r.d.state.vault
	minLen := 30
	if err := v.pw.SetPolicyOverride(vault.PolicyOverride{MinLength: &minLen}); err != nil {
		t.Fatal(err)
	}
	if pol, err := v.pw.Policy(); err != nil || pol.MinLength == minLen {
		t.Fatalf("a stored value applies with console_read_only: %+v %v", pol, err)
	}
	em := p.rescue(t)
	until := time.Now().Add(24 * time.Hour)
	status, body := p.do(t, http.MethodPut, "apps/app/transition", em, webapi.TransitionRequest{Until: &until}, nil)
	want(t, "transition", status, body, http.StatusForbidden, "not_allowed")
	minLen2 := 14
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen2}}, nil)
	want(t, "settings", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, "console_read_only = true") {
		t.Errorf("the refusal does not name console_read_only: %s", body)
	}
	var s webapi.Settings
	status, body = p.do(t, http.MethodGet, "settings", em, nil, &s)
	want(t, "settings", status, body, http.StatusOK, "")
	if len(s.Editable) != 0 {
		t.Fatalf("editable with console_read_only: %v", s.Editable)
	}
}

// serveReloads answers the reloads the controller of p asks for, as the
// serve loop does; the new generations are stopped at the end.
func (p *panelRun) serveReloads(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var mu sync.Mutex
	var gens []*daemon
	t.Cleanup(func() {
		cancel()
		<-done
		mu.Lock()
		defer mu.Unlock()
		for i := len(gens) - 1; i >= 0; i-- {
			gens[i].stop()
		}
	})
	o := p.r.d.opts
	o.State = p.r.d.state
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case req := <-p.ctl.reqs:
				old := p.ctl.cur.Load()
				next, err := reload(ctx, old, p.r.path, true, o, func(next *daemon) {
					p.ctl.cur.Store(next)
					next.recipientsChanged(old, req.by, req.ip)
				})
				if err == nil {
					mu.Lock()
					gens = append(gens, next)
					mu.Unlock()
				}
				req.done <- err
			}
		}
	}()
}

// reloadFile changes the configuration file and reloads it through the
// controller, as SIGHUP does.
func (p *panelRun) reloadFile(t *testing.T, edit func(string) string) {
	t.Helper()
	b, err := os.ReadFile(p.r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.r.path, []byte(edit(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.ctl.Reload(context.Background()); err != nil {
		t.Fatalf("reload: %v\n%s", err, p.r.logs.String())
	}
}

// consoleBind binds to an application of the console over ldaps.
func (p *panelRun) consoleBind(t *testing.T, addr, dn, pw string) error {
	t.Helper()
	c, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(p.r.tlsConfig(t)))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	c.SetTimeout(5 * time.Second)
	return c.Bind(dn, pw)
}

// helpdesk is the request of a new application of the console.
func helpdeskRequest(addr string) webapi.AppRequest {
	return webapi.AppRequest{Name: "helpdesk", Title: "Help desk", DataLocation: "own", Listen: addr, Base: "OU=Office,DC=test,DC=aldap",
		Attrs: []string{"sAMAccountName", "mail", "displayName"}, BindDN: "cn=helpdesk-reader,ou=helpdesk,dc=aldap"}
}

// TestStage31g_ConsoleApp is TESTING.md 233 for an application of the
// console: it is created with a password shown once and kept as a hash
// only; it serves on an address of console_listen; a reissue stops the
// old password at once; the export has no secret; every change is an
// event; a name of the file, an address outside console_listen and an
// invalid value are refused; without console_apps it stays in the store,
// does not apply and the notice names the key (SPEC §32.11).
func TestStage31g_ConsoleApp(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	p := startPanel(t, "vault", fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr))
	p.serveReloads(t)
	em := p.rescue(t)

	var form webapi.AppForm
	status, body := p.do(t, http.MethodGet, "console/app-form", em, nil, &form)
	want(t, "form", status, body, http.StatusOK, "")
	if !slices.Equal(form.Listen, []string{addr}) || !form.TOTP {
		t.Fatalf("form: %s", body)
	}
	for _, tc := range []struct {
		name  string
		edit  func(*webapi.AppRequest)
		code  string
		field string
	}{
		{"a name of the file", func(r *webapi.AppRequest) { r.Name = "app" }, "exists", ""},
		{"a bad name", func(r *webapi.AppRequest) { r.Name = "Help Desk" }, "bad_request", "name"},
		{"an address outside console_listen", func(r *webapi.AppRequest) { r.Listen = p.r.ldapsAddr }, "bad_request", "listen"},
		{"every attribute", func(r *webapi.AppRequest) { r.Attrs = []string{"*"} }, "bad_request", "attrs"},
		{"no technical login", func(r *webapi.AppRequest) { r.BindDN = "" }, "bad_request", "bind_dn"},
		{"a bad filter", func(r *webapi.AppRequest) { r.Filter = "(uid=" }, "bad_request", "filter"},
	} {
		req := helpdeskRequest(addr)
		tc.edit(&req)
		status, body = p.do(t, http.MethodPost, "apps", em, req, nil)
		want(t, tc.name, status, body, map[string]int{"exists": http.StatusConflict}[tc.code]|map[string]int{"bad_request": http.StatusBadRequest}[tc.code], tc.code)
		// The refusal names the value, so that the console marks its field.
		if tc.field != "" && !strings.Contains(body, `"field":"`+tc.field+`"`) {
			t.Errorf("%s: the refusal does not name the field %s: %s", tc.name, tc.field, body)
		}
	}

	req := helpdeskRequest(addr)
	var created webapi.AppPassword
	status, body = p.do(t, http.MethodPost, "apps", em, req, &created)
	want(t, "create", status, body, http.StatusCreated, "")
	if len(created.Password) < 32 || created.Name != "helpdesk" || created.BindDN != req.BindDN {
		t.Fatalf("created: %+v", created)
	}
	p.wantAction(t, "app_create helpdesk "+tRescueUser+" admin")
	if err := p.consoleBind(t, addr, req.BindDN, created.Password); err != nil {
		t.Fatalf("bind with the technical password: %v", err)
	}
	if err := p.consoleBind(t, addr, req.BindDN, created.Password+"x"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind with a wrong password: %v", err)
	}
	// The password is shown once: the store keeps its hash only.
	v := p.ctl.daemon().state.vault
	if err := v.st.ForEach(store.BucketConsoleApps, func(k string, raw []byte) error {
		if strings.Contains(string(raw), created.Password) {
			t.Errorf("record %s holds the password", k)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var page webapi.AppPage
	status, body = p.do(t, http.MethodGet, "apps/helpdesk", em, nil, &page)
	want(t, "page", status, body, http.StatusOK, "")
	if page.Origin != webapi.OriginConsole || !page.Editable || page.Console.App == nil || strings.Contains(body, created.Password) ||
		strings.Contains(body, "$argon2id$") {
		t.Fatalf("page: %s", body)
	}

	// A reissue stops the old password at once.
	var again webapi.AppPassword
	status, body = p.do(t, http.MethodPost, "apps/helpdesk/password", em, nil, &again)
	want(t, "reissue", status, body, http.StatusOK, "")
	if again.Password == created.Password || len(again.Password) < 32 {
		t.Fatalf("reissued: %+v", again)
	}
	p.wantAction(t, "app_password helpdesk "+tRescueUser+" admin")
	if err := p.consoleBind(t, addr, req.BindDN, created.Password); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("the old password after a reissue: %v", err)
	}
	if err := p.consoleBind(t, addr, req.BindDN, again.Password); err != nil {
		t.Fatalf("the new password: %v", err)
	}
	// The technical password of the file is not reissued.
	status, body = p.do(t, http.MethodPost, "apps/app/password", em, nil, nil)
	want(t, "reissue of a file application", status, body, http.StatusBadRequest, "bad_request")

	var export webapi.AppExport
	status, body = p.do(t, http.MethodGet, "apps/helpdesk/toml", em, nil, &export)
	want(t, "export", status, body, http.StatusOK, "")
	if !strings.Contains(export.TOML, "[profile.helpdesk]") || strings.Contains(export.TOML, again.Password) || strings.Contains(export.TOML, "argon2") {
		t.Fatalf("export: %s", export.TOML)
	}

	req.Title = "Service desk"
	status, body = p.do(t, http.MethodPut, "apps/helpdesk", em, req, nil)
	want(t, "update", status, body, http.StatusOK, "")
	p.wantAction(t, "app_update helpdesk "+tRescueUser+" admin")
	if got := p.ctl.daemon().cfg.Profiles["helpdesk"]; got == nil || got.Title != "Service desk" || got.Origin("title") != config.OriginConsole {
		t.Fatalf("after the update: %+v", got)
	}
	bad := req
	bad.Group = "not a DN"
	status, body = p.do(t, http.MethodPut, "apps/helpdesk", em, bad, nil)
	want(t, "an invalid change", status, body, http.StatusBadRequest, "bad_request")
	if err := p.consoleBind(t, addr, req.BindDN, again.Password); err != nil {
		t.Fatalf("after a refused change: %v", err)
	}
	// The file applications are read only without console = "edit".
	title := "Wiki"
	status, body = p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{Title: &title}, nil)
	want(t, "edit of a file application", status, body, http.StatusForbidden, "not_allowed")
	if !strings.Contains(body, `profile.app.console = \"edit\"`) {
		t.Errorf("the refusal does not name the key: %s", body)
	}

	// Without console_apps it stays in the store, does not apply and the
	// notice names the key; closing the notice is an event.
	p.reloadFile(t, func(s string) string { return strings.Replace(s, "console_apps = true\n", "", 1) })
	if err := p.consoleBind(t, addr, req.BindDN, again.Password); err == nil {
		t.Fatal("an application of the admin panel serves without console_apps")
	}
	ci := p.ctl.Console()
	if ci.Notice == nil || len(ci.Notice.Items) != 1 || ci.Notice.Items[0].Kind != webapi.UnappliedApp || ci.Notice.Items[0].Key != keyConsoleApps {
		t.Fatalf("notice: %+v", ci.Notice)
	}
	var list []webapi.App
	status, body = p.do(t, http.MethodGet, "apps", em, nil, &list)
	want(t, "list", status, body, http.StatusOK, "")
	if i := slices.IndexFunc(list, func(a webapi.App) bool { return a.Name == "helpdesk" }); i < 0 || !list[i].NotApplied {
		t.Fatalf("list: %s", body)
	}
	status, body = p.do(t, http.MethodPost, "apps", em, helpdeskRequest(addr), nil)
	want(t, "create without console_apps", status, body, http.StatusForbidden, "not_allowed")
	status, body = p.do(t, http.MethodPost, "console/notice/close", em, webapi.NoticeCloseRequest{Fingerprint: "0000000000000000"}, nil)
	want(t, "close another set", status, body, http.StatusBadRequest, "bad_request")
	status, body = p.do(t, http.MethodPost, "console/notice/close", em, webapi.NoticeCloseRequest{Fingerprint: ci.Notice.Fingerprint}, nil)
	want(t, "close", status, body, http.StatusNoContent, "")
	p.wantAction(t, "notice_close  "+tRescueUser+" admin")
	if ci := p.ctl.Console(); ci.Notice != nil {
		t.Fatalf("the closed notice is shown: %+v", ci.Notice)
	}

	// With the permission again it applies with the same password; then
	// it is deleted with its password.
	p.reloadFile(t, func(s string) string {
		return strings.Replace(s, "[web.admin]\n", "[web.admin]\nconsole_apps = true\n", 1)
	})
	if err := p.consoleBind(t, addr, req.BindDN, again.Password); err != nil {
		t.Fatalf("with console_apps again: %v", err)
	}
	status, body = p.do(t, http.MethodDelete, "apps/helpdesk", em, nil, nil)
	want(t, "delete", status, body, http.StatusNoContent, "")
	p.wantAction(t, "app_delete helpdesk "+tRescueUser+" admin")
	if err := p.consoleBind(t, addr, req.BindDN, again.Password); err == nil {
		t.Fatal("a deleted application serves")
	}
	if _, err := v.st.Get(store.BucketConsoleApps, "password/helpdesk"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the password of a deleted application: %v", err)
	}
}

// TestStage31g_EditFileApp: with console = "edit" the console sets the
// title, the group and the 2FA of an application of the file on top of
// the file; without it they stay in the store and do not apply.
func TestStage31g_EditFileApp(t *testing.T) {
	p := startPanelApp(t, "vault", "", "console = \"edit\"\n")
	p.serveReloads(t)
	em := p.rescue(t)
	title, group, totp := "Wiki", "CN=Wiki,OU=Groups,DC=test,DC=aldap", true
	status, body := p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{Title: &title, Group: &group, SecondFactor: &totp}, nil)
	want(t, "edit", status, body, http.StatusOK, "")
	p.wantAction(t, "app_edit app "+tRescueUser+" admin")
	prof := p.ctl.daemon().cfg.Profiles["app"]
	if prof.Title != title || prof.SecondFactor != "totp" || !strings.Contains(prof.Filter, "(memberOf="+group+")") || prof.Origin("title") != config.OriginConsole {
		t.Fatalf("after the edit: %q %q %q", prof.Title, prof.SecondFactor, prof.Filter)
	}
	var page webapi.AppPage
	status, body = p.do(t, http.MethodGet, "apps/app", em, nil, &page)
	want(t, "page", status, body, http.StatusOK, "")
	if page.Console.Origin != webapi.OriginFile || page.Console.Stored == nil || *page.Console.Stored.Title != title || *page.Console.File.Title == title {
		t.Fatalf("page: %s", body)
	}
	bad := "not a DN"
	status, body = p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{Group: &bad}, nil)
	want(t, "an invalid group", status, body, http.StatusBadRequest, "bad_request")
	// The value of the file returns the value of the file.
	status, body = p.do(t, http.MethodPut, "apps/app/console", em, webapi.EditRequest{Title: page.Console.File.Title, Group: &group, SecondFactor: &totp}, nil)
	want(t, "back to the title of the file", status, body, http.StatusOK, "")
	if prof := p.ctl.daemon().cfg.Profiles["app"]; prof.Title == title || prof.Origin("title") == config.OriginConsole {
		t.Fatalf("the title of the file does not apply: %q", prof.Title)
	}

	p.reloadFile(t, func(s string) string { return strings.Replace(s, "console = \"edit\"\n", "", 1) })
	if prof := p.ctl.daemon().cfg.Profiles["app"]; prof.SecondFactor == "totp" {
		t.Fatal("the values of the admin panel apply without console = edit")
	}
	ci := p.ctl.Console()
	if ci.Notice == nil || len(ci.Notice.Items) != 1 || ci.Notice.Items[0].Kind != webapi.UnappliedEdit || ci.Notice.Items[0].Key != `profile.app.console = "edit"` {
		t.Fatalf("notice: %+v", ci.Notice)
	}
}
