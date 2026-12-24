package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// TestStage25f_LinkForPanelRole: a password link for an account that holds
// a role in the panel is created only by an administrator with the role
// admin; an operator and an API token are refused (scenario 153).
func TestStage25f_LinkForPanelRole(t *testing.T) {
	p := startPanel(t, "vault", "")
	ctx := context.Background()
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	p.r.setOwnPassword(t, "dan.davis", danOwn)
	p.connect2FA(t, "alice.adams")
	p.connect2FA(t, "dan.davis")
	status, alice := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK || alice.Role != config.RoleAdmin {
		t.Fatalf("sign-in of alice.adams: %d %+v", status, alice.SessionInfo)
	}
	status, dan := p.signIn(t, "dan.davis", consolePass("dan.davis"))
	if status != http.StatusOK || dan.Role != config.RoleOperator {
		t.Fatalf("sign-in of dan.davis: %d %+v", status, dan.SessionInfo)
	}

	// The card marks the account, so the panel hides the button; the role
	// itself is for the role admin (SPEC §42.1).
	var card struct {
		PanelRole  string `json:"panel_role"`
		Restricted bool   `json:"restricted"`
	}
	status, body := p.do(t, http.MethodGet, "users/kate.king", dan, nil, &card)
	want(t, "card of a viewer", status, body, http.StatusOK, "")
	if card.PanelRole != "" || !card.Restricted {
		t.Fatalf("kate.king for an operator: %+v, want the mark without the role", card)
	}
	status, body = p.do(t, http.MethodGet, "users/kate.king", alice, nil, &card)
	want(t, "card of a viewer", status, body, http.StatusOK, "")
	if card.PanelRole != config.RoleViewer {
		t.Fatalf("panel_role of kate.king = %q, want %q", card.PanelRole, config.RoleViewer)
	}
	var plain webapi.UserCard
	status, body = p.do(t, http.MethodGet, "users/tina.tanner", dan, nil, &plain)
	want(t, "card of an account without a role", status, body, http.StatusOK, "")
	if plain.PanelRole != "" {
		t.Fatalf("panel_role of tina.tanner = %q, want none", plain.PanelRole)
	}

	for _, name := range []string{"kate.king", "hank.hill", "alice.adams"} {
		status, body = p.do(t, http.MethodPost, "users/"+name+"/link", dan, nil, nil)
		want(t, "an operator creates a link for "+name, status, body, http.StatusForbidden, "forbidden")
	}
	var link api.UserLink
	status, body = p.do(t, http.MethodPost, "users/tina.tanner/link", dan, nil, &link)
	want(t, "an operator creates a link for an account without a role", status, body, http.StatusOK, "")
	if link.Code == "" {
		t.Fatalf("no link: %s", body)
	}
	status, body = p.do(t, http.MethodPost, "users/kate.king/link", alice, nil, &link)
	want(t, "an administrator creates a link for a viewer", status, body, http.StatusOK, "")
	// Revoking is not restricted: an operator ends a link another created.
	status, body = p.do(t, http.MethodDelete, "users/kate.king/link", dan, nil, nil)
	want(t, "an operator revokes a link of a viewer", status, body, http.StatusNoContent, "")

	// An API token has no role in the panel.
	if _, err := p.ctl.UserLink(ctx, "kate.king", "aldapctl"); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("API link for a viewer: %v, want ErrForbidden", err)
	}
	if _, err := p.ctl.UserLink(ctx, "tina.tanner", "aldapctl"); err != nil {
		t.Fatalf("API link for an account without a role: %v", err)
	}
}

// TestStage25f_LocalStateRepeat is TESTING 154 on the daemon: the repeat
// of a bind refused for an account without an own password is answered
// from the negative cache, and the pair works at once after the password
// is set.
func TestStage25f_LocalStateRepeat(t *testing.T) {
	r, _ := startLocal(t, "", "")
	for i, want := range []string{"bind_fail no_local_password", "bind_blocked negative_cache"} {
		err := r.userBind(t, "bob.brown", bobOwn)
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			t.Fatalf("bind %d: %v, want invalidCredentials", i+1, err)
		}
		kind, reason, _ := strings.Cut(want, " ")
		r.wantEvent(t, kind, reason)
	}
	r.setOwnPassword(t, "bob.brown", bobOwn)
	if err := r.userBind(t, "bob.brown", bobOwn); err != nil {
		t.Fatalf("the pair after the password was set: %v", err)
	}
	r.wantBind(t, "bob.brown", "local")
}

// releaseProblems lists what makes a release workflow publish or run by
// itself: any trigger but workflow_dispatch and any publishing step or
// write permission (SPEC §24.6).
func releaseProblems(text string) []string {
	var out []string
	for trigger := range yamlBlocks(strings.Split(text, "\n"), "on:", 2) {
		if trigger != "workflow_dispatch" {
			out = append(out, "trigger "+trigger)
		}
	}
	for _, s := range []string{"softprops/action-gh-release", "gh release", "cosign", "contents: write", "id-token: write",
		"packages: write", "PUSH=1", "docker push", "podman push", "upload-release-assets: true"} {
		if strings.Contains(text, s) {
			out = append(out, s)
		}
	}
	return out
}

// TestReleaseWorkflowManual is TESTING.md 162: release.yml runs by hand
// only and publishes nothing.
func TestReleaseWorkflowManual(t *testing.T) {
	b, err := os.ReadFile(repoPath(t, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\non:\n  workflow_dispatch:\n") {
		t.Error("release.yml: no workflow_dispatch trigger")
	}
	if p := releaseProblems(string(b)); len(p) > 0 {
		t.Errorf("release.yml: %v", p)
	}
}

// TestReleaseWorkflowManual_Detects: the check reports a tag trigger and a
// publishing step.
func TestReleaseWorkflowManual_Detects(t *testing.T) {
	bad := "on:\n  push:\n    tags: [\"v*\"]\n  workflow_dispatch:\njobs:\n  release:\n    permissions:\n      contents: write\n    steps:\n      - uses: softprops/action-gh-release@0 # v3\n"
	got := strings.Join(releaseProblems(bad), ",")
	for _, want := range []string{"trigger push", "contents: write", "softprops/action-gh-release"} {
		if !strings.Contains(got, want) {
			t.Errorf("not reported: %s (got %s)", want, got)
		}
	}
}

// TestStage25f_TermsURL: the address of the terms of use comes from
// [web.portal] terms_url, the panel replaces or removes it, an address
// other than https is refused by the core, and settings_changed names the
// key (SPEC §22.1, TESTING 161).
func TestStage25f_TermsURL(t *testing.T) {
	p := startPageWith(t, "", "terms_url = \"https://example.org/terms\"\n")
	em := p.rescue(t)
	var info webapi.PortalInfo
	status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.TermsURL != "https://example.org/terms" {
		t.Fatalf("terms_url of the configuration: %q", info.TermsURL)
	}
	set := func(terms string) (int, string) {
		return p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: &vault.PageOverride{TermsURL: &terms}}, nil)
	}
	for _, bad := range []string{"http://example.org/terms", "javascript:alert(1)", "https://user@example.org/", "https://example.org/a b", "https:///terms", "//example.org/terms"} {
		status, body := set(bad)
		want(t, "terms_url "+bad, status, body, http.StatusBadRequest, "bad_request")
	}
	status, body = set("https://example.org/legal?v=2#terms")
	want(t, "terms_url changed", status, body, http.StatusOK, "")
	status, body = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.TermsURL != "https://example.org/legal?v=2#terms" {
		t.Fatalf("terms_url after the change: %q", info.TermsURL)
	}
	var changed events.Record
	waitFor(t, func() bool {
		for _, ev := range p.events(events.SettingsChanged, nil) {
			if strings.Contains(fmt.Sprint(ev.Data["keys"]), "web.portal.terms_url") {
				changed = ev
				return true
			}
		}
		return false
	})
	if raw, _ := json.Marshal(changed); strings.Contains(string(raw), "legal") {
		t.Fatalf("settings_changed carries the address: %s", raw)
	}
	// An empty address removes the link of the configuration.
	status, body = set("")
	want(t, "terms_url removed", status, body, http.StatusOK, "")
	status, body = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	if info.TermsURL != "" {
		t.Fatalf("terms_url after removal: %q", info.TermsURL)
	}
	// The version of the core is told to a signed-in administrator only.
	var sess webapi.SessionInfo
	status, body = p.do(t, http.MethodGet, "session", em, nil, &sess)
	want(t, "session", status, body, http.StatusOK, "")
	if sess.Version != version || em.Version != version {
		t.Fatalf("session version %q, sign-in %q, want %q", sess.Version, em.Version, version)
	}
	status, body = p.do(t, http.MethodGet, "info", webapi.Login{}, nil, nil)
	if strings.Contains(body, `"version"`) {
		t.Fatalf("info before sign-in names the version: %d %s", status, body)
	}
}

// TestStage25f_TermsURLConfig: a terms_url other than https is an error
// of the configuration.
func TestStage25f_TermsURLConfig(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://example.org/terms", true},
		{"https://example.org:8443/legal/terms?lang=uk#use", true},
		{"https://example.org", true},
		{"http://example.org/terms", false},
		{"HTTPS://example.org/terms", false},
		{"ftp://example.org/terms", false},
		{"javascript:alert(1)", false},
		{"https://user:pass@example.org/", false},
		{"https://example.org/a b", false},
		{"https://example.org/\tx", false},
		{"https:///terms", false},
		{"https://example.org:0/", false},
		{"https://example.org:/", false},
		{"https://example.org/\\x", false},
		{"https://example.org/" + strings.Repeat("a", config.WebMaxTermsURL), false},
	} {
		err := config.CheckTermsURL(tc.url)
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v, want ok %v", tc.url, err, tc.ok)
		}
		p := config.WebPortal{SessionIdle: config.Duration(10 * time.Minute), SessionMax: config.Duration(time.Hour), TermsURL: tc.url, Password: config.PortalPasswordAldap,
			Style: config.PortalStyleDefault, Color: config.PortalColorDefault, Background: config.PortalBackgroundDefault, DirectoryPasswordName: config.PortalPasswordNameDefault}
		if err := p.Validate(); (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "web.portal.terms_url")) {
			t.Errorf("[web.portal] terms_url = %q: %v, want ok %v", tc.url, err, tc.ok)
		}
	}
}
