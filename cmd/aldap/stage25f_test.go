package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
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
	status, alice := p.signIn(t, "alice.adams", aliceOwn)
	if status != http.StatusOK || alice.Role != config.RoleAdmin {
		t.Fatalf("sign-in of alice.adams: %d %+v", status, alice.SessionInfo)
	}
	status, dan := p.signIn(t, "dan.davis", danOwn)
	if status != http.StatusOK || dan.Role != config.RoleOperator {
		t.Fatalf("sign-in of dan.davis: %d %+v", status, dan.SessionInfo)
	}

	// The card names the role, so the panel hides the button.
	var card webapi.UserCard
	status, body := p.do(t, http.MethodGet, "users/kate.king", dan, nil, &card)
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
