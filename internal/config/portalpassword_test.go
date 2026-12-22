package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestValidate_PortalPassword covers TESTING 393 and the configuration
// part of 399: web.portal.password = directory needs the vault mode and
// says its risk; with it, and only with it, the window in which people
// connect 2FA needs no profile that checks a code first, and a profile
// with passwords of applications alone may have a transition period.
func TestValidate_PortalPassword(t *testing.T) {
	t.Parallel()
	const (
		page     = "[web.portal]\npassword = \"directory\"\n"
		window   = "self_enroll_until = \"2027-01-15T00:00:00Z\"\nself_enroll_cidrs = [\"192.0.2.0/24\"]\n"
		perApp   = "password = \"per_profile\"\ntransition_until = \"2027-03-01T00:00:00Z\"\n"
		risk     = "creates a password for an application"
		needs    = "needs server.mode = vault"
		noEffect = "has no effect without a [[web.client]]"
	)
	for _, tt := range []struct {
		name   string
		body   string
		path   string // of the expected error; "" = none for the keys of this test
		msg    string
		warned []string // texts of the warnings at web.portal.password
	}{
		{"default", vaultLocal("") + portalClient, "", "", nil},
		{"vault", vaultLocal("") + portalClient + page, "", "", []string{risk}},
		{"no_page", vaultLocal("") + page, "", "", []string{risk, noEffect}},
		{"proxy", directoryCode(testStore, "") + page, KeyPortalPassword, needs, nil},
		{"proxy_no_store", minimalTOML + page, KeyPortalPassword, needs, nil},
		{"standalone", "[server]\nmode = \"standalone\"\n" + minimalTOML + page, KeyPortalPassword, needs, nil},
		{"window", vaultLocal("") + portalClient + page + window, "", "", []string{risk}},
		{"window_own_password", vaultLocal("") + portalClient + "[web.portal]\n" + window, KeySelfEnrollUntil, "or web.portal.password = directory", nil},
		{"per_profile", vaultLocal(perApp) + portalClient + page, "", "", []string{risk}},
		{"per_profile_own_password", vaultLocal(perApp) + portalClient + "[web.portal]\npassword = \"aldap\"\n", "profile.app.transition_until", "only with web.portal.password = directory", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := Validator{Now: func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }}.Validate(mustLoad(t, tt.body))
			if tt.path != "" && !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
			for _, e := range rep.Errors {
				if tt.path == "" && (strings.HasPrefix(e.Path, "web.portal") || strings.HasPrefix(e.Path, "profile.app.")) {
					t.Errorf("unexpected error %s", e)
				}
			}
			n := 0
			for _, w := range rep.Warnings {
				if w.Path != KeyPortalPassword {
					continue
				}
				n++
				if !slices.ContainsFunc(tt.warned, func(text string) bool { return strings.Contains(w.Msg, text) }) {
					t.Errorf("unexpected warning %s", w)
				}
			}
			if n != len(tt.warned) {
				t.Errorf("%d warnings at %s, want %d: %v", n, KeyPortalPassword, len(tt.warned), rep.Warnings)
			}
		})
	}
}

// TestValidate_TransitionCode: the warning that a profile with 2FA takes
// no password of the directory in its transition period is not shown
// where it does.
func TestValidate_TransitionCode(t *testing.T) {
	t.Parallel()
	keys := "second_factor = \"totp\"\ntransition_until = \"2027-03-01T00:00:00Z\"\n"
	for page, want := range map[string]bool{"aldap": true, "directory": false} {
		rep := Validator{}.Validate(mustLoad(t, vaultLocal(keys)+portalClient+"[web.portal]\npassword = \""+page+"\"\n"))
		if got := hasIssue(rep.Warnings, "profile.app.transition_until", "refused in the transition period too"); got != want {
			t.Errorf("%s: %v, want %v", page, got, want)
		}
	}
}
