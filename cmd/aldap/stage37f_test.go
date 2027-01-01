package main

// Tests of stage 37f: the look of the user page (SPEC §40).

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// lookKeys are the keys of the look.
var lookKeys = []string{keyPageStyle, keyPageColor, keyPageBackground}

func (p *pageRun) look(t *testing.T) [3]string {
	t.Helper()
	var info webapi.PortalInfo
	status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	return [3]string{info.Style, info.Color, info.Background}
}

// TestStage37f_Look is TESTING.md 405 and 406 on the daemon: without the
// keys the look has its defaults; the values of the file reach the page;
// the console sets each of them from the closed lists and goes back to
// the file, without a restart and with an event that names the keys.
func TestStage37f_Look(t *testing.T) {
	if got := startPage(t, "").look(t); got != [3]string{"plain", "blue", "soft"} {
		t.Fatalf("without the keys: %q", got)
	}
	if got := startPageWith(t, "", "style = \"glass\"\nbackground = \"dawn\"\n").look(t); got != [3]string{"glass", "blue", "dawn"} {
		t.Fatalf("glass in the file: %q", got)
	}
	p := startPageWith(t, "", "color = \"pine\"\nbackground = \"dawn\"\n")
	if got := p.look(t); got != [3]string{"plain", "pine", "dawn"} {
		t.Fatalf("the values of the file: %q", got)
	}
	em := p.rescue(t)
	set := func(o *vault.PageOverride) (int, string, webapi.Settings) {
		t.Helper()
		var s webapi.Settings
		status, body := p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: o}, &s)
		return status, body, s
	}
	for _, color := range config.PortalColors {
		for _, background := range config.PortalBackgrounds {
			if color != "copper" && background != "deep" {
				continue
			}
			status, body, s := set(&vault.PageOverride{Color: &color, Background: &background})
			want(t, color+" "+background, status, body, http.StatusOK, "")
			if got := p.look(t); got != [3]string{"plain", color, background} || s.Page.Effective.Color != color || s.Page.Configured.Color != "pine" {
				t.Fatalf("%s %s: the page has %q, settings %+v", color, background, got, s.Page)
			}
		}
	}
	// The style glass keeps the background: it is there again with plain
	// (TESTING.md 421).
	for _, style := range []string{"glass", "plain"} {
		status, body, s := set(&vault.PageOverride{Style: &style, Color: new("copper"), Background: new("deep")})
		want(t, style, status, body, http.StatusOK, "")
		if got := p.look(t); got != [3]string{style, "copper", "deep"} || s.Page.Effective.Style != style {
			t.Fatalf("%s: the page has %q, settings %+v", style, got, s.Page)
		}
	}
	waitFor(t, func() bool {
		return len(p.events(events.SettingsChanged, func(e events.Record) bool {
			return strings.Contains(fmt.Sprint(e.Data["keys"]), keyPageStyle)
		})) > 0
	})
	waitFor(t, func() bool {
		return len(p.events(events.SettingsChanged, func(e events.Record) bool {
			keys := fmt.Sprint(e.Data["keys"])
			return strings.Contains(keys, keyPageColor) && strings.Contains(keys, keyPageBackground)
		})) > 0
	})

	// A value outside the lists changes nothing.
	was := p.look(t)
	for _, v := range []string{"", "red", "Blue", "#2457d6", "blue\"><b>", "url(https://192.0.2.1/x)"} {
		for i, o := range []*vault.PageOverride{{Style: &v}, {Color: &v}, {Background: &v}} {
			status, body, _ := set(o)
			want(t, lookKeys[i]+" = "+v, status, body, http.StatusBadRequest, "bad_request")
		}
	}
	if got := p.look(t); got != was {
		t.Fatalf("a refused value was applied: %q", got)
	}
	status, body, s := set(nil)
	want(t, "back to the file", status, body, http.StatusOK, "")
	if got := p.look(t); got != [3]string{"plain", "pine", "dawn"} || !s.Page.Stored.Empty() {
		t.Fatalf("back to the file: %q, stored %+v", got, s.Page.Stored)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage37f_ProxyPage: in proxy the settings of the user page are open
// to the console while the page exists, by the group portal of
// console_edit; the generator and the choice of the password, which only
// own passwords need, stay refused.
func TestStage37f_ProxyPage(t *testing.T) {
	start := func(t *testing.T, admin string) *pageRun {
		t.Helper()
		return &pageRun{panelRun: startPanelProfile(t, "proxy", pageGroups+admin, pageClient(t)+"base_url = \"https://portal.example.org\"\n", replicaApp+"second_factor = \"totp\"\n")}
	}
	org, color, sub := "Example Org, branch", "ocean", "Вхід"
	t.Run("allowed", func(t *testing.T) {
		p := start(t, "console_edit = [\"portal\"]\n")
		em := p.rescue(t)
		var s webapi.Settings
		status, body := p.do(t, http.MethodGet, "settings", em, nil, &s)
		want(t, "settings", status, body, http.StatusOK, "")
		if s.Page == nil || s.Page.Configured.OrgName != "Example Org" || s.Page.Effective.Color != "blue" || s.Policy != nil {
			t.Fatalf("settings: %s", body)
		}
		status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{OrgName: &org, Color: &color, SubtitleUK: &sub}}, &s)
		want(t, "the settings of the page", status, body, http.StatusOK, "")
		var info webapi.PortalInfo
		status, body = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
		want(t, "info", status, body, http.StatusOK, "")
		if info.OrgName != org || info.Color != color || info.Subtitle["uk"] != sub || info.Background != "soft" {
			t.Fatalf("the page: %s", body)
		}
		words, password := 6, config.PortalPasswordDirectory
		for name, o := range map[string]*vault.PageOverride{
			"generator": {OrgName: &org, Generator: vault.GeneratorOverride{Words: &words}},
			"password":  {OrgName: &org, Password: &password},
		} {
			status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: o}, nil)
			want(t, name+" in proxy", status, body, http.StatusConflict, "not_vault")
		}
		if got := p.look(t); got[1] != color {
			t.Fatalf("a refused change was applied: %q", got)
		}
		schematest.Check(t, p.events("", nil)...)
	})
	t.Run("not allowed by the file", func(t *testing.T) {
		p := start(t, "console_edit = []\n")
		em := p.rescue(t)
		status, body := p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{OrgName: &sub}}, nil)
		want(t, "a key of the file", status, body, http.StatusForbidden, "not_allowed")
		status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{Color: &color}}, nil)
		want(t, "a key the file does not give", status, body, http.StatusOK, "")
		if got := p.look(t); got[1] != color {
			t.Fatalf("the page has %q", got)
		}
	})
}
