package main

// Tests of stage 37g: the user page as an application (SPEC §41.5).

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

func (p *pageRun) install(t *testing.T) bool {
	t.Helper()
	var info webapi.PortalInfo
	status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	return info.Install
}

// TestStage37g_Install is TESTING.md 440 on the daemon: off without the
// key; the file and the console set it, without a restart and with an
// event that names the key; the console changes it only with the group
// portal.
func TestStage37g_Install(t *testing.T) {
	if startPageWith(t, "", "install = true\n").install(t) != true {
		t.Error("the value of the file does not reach the page")
	}
	p := startPage(t, "")
	if p.install(t) {
		t.Fatal("on without the key")
	}
	em := p.rescue(t)
	set := func(o *vault.PageOverride) webapi.Settings {
		t.Helper()
		var s webapi.Settings
		status, body := p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: o}, &s)
		want(t, "settings", status, body, http.StatusOK, "")
		return s
	}
	if s := set(&vault.PageOverride{Install: new(true)}); !p.install(t) || !s.Page.Effective.Install || s.Page.Configured.Install {
		t.Fatalf("on by the admin panel: %+v", s.Page)
	}
	if s := set(nil); p.install(t) || !s.Page.Stored.Empty() {
		t.Fatalf("back to the file: %+v", s.Page)
	}
	changes := func() int {
		return len(p.events(events.SettingsChanged, func(e events.Record) bool { return strings.Contains(fmt.Sprint(e.Data["keys"]), "web.portal.install") }))
	}
	waitFor(t, func() bool { return changes() == 2 })
	schematest.Check(t, p.events("", nil)...)

	closed := &pageRun{panelRun: startPanelProfile(t, "proxy", pageGroups+"console_edit = []\n", pageClient(t)+"base_url = \"https://portal.example.org\"\ninstall = false\n", replicaApp+"second_factor = \"totp\"\n")}
	status, body := closed.do(t, http.MethodPut, "settings", closed.rescue(t), webapi.SettingsRequest{Page: &vault.PageOverride{Install: new(true)}}, nil)
	want(t, "a key the file gives", status, body, http.StatusForbidden, "not_allowed")
	if closed.install(t) {
		t.Error("a refused change was applied")
	}
}
