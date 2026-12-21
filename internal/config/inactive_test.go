package config

import (
	"strings"
	"testing"
	"time"
)

// TestValidate_Inactive: the keys of the lock for inactivity (SPEC §34)
// only in vault and standalone, within their bounds, with a warning
// shorter than the limit in force (TESTING.md 288, 296).
func TestValidate_Inactive(t *testing.T) {
	t.Parallel()
	vaulted := func(policy, app string) string {
		return testVaultMode + "[vault.policy]\nbreached_check = \"off\"\n" + policy + withProfile("auth = \"local\"\n"+app) + "[profile.app.cache]\nmode = \"replica\"\n"
	}
	tests := []struct {
		name, body, path, msg string
	}{
		{"account short", vaulted("inactive_lock_after = \"23h\"\n", ""), "vault.policy.inactive_lock_after", "between 24h and 87600h"},
		{"account long", vaulted("inactive_lock_after = \"87601h\"\n", ""), "vault.policy.inactive_lock_after", "between 24h and 87600h"},
		{"app negative", vaulted("app_inactive_after = \"-48h\"\n", ""), "vault.policy.app_inactive_after", "between 24h and 87600h"},
		{"warning word", vaulted("inactive_warning = \"never\"\n", ""), "vault.policy.inactive_warning", "off or a duration"},
		{"warning short", vaulted("inactive_warning = \"1h\"\n", ""), "vault.policy.inactive_warning", "between 24h and 2160h"},
		{"warning not shorter", vaulted("inactive_lock_after = \"336h\"\n", ""), "vault.policy.inactive_warning", "shorter than inactive_lock_after"},
		{"warning not shorter for apps", vaulted("app_inactive_after = \"100h\"\ninactive_warning = \"100h\"\n", ""), "vault.policy.inactive_warning", "shorter than app_inactive_after"},
		{"profile word", vaulted("", "inactive_after = \"sometimes\"\n"), "profile.app.inactive_after", "off or a duration"},
		{"profile short", vaulted("", "inactive_after = \"2h\"\n"), "profile.app.inactive_after", "between 24h and 87600h"},
		{"profile warning", vaulted("", "inactive_warning = \"3000h\"\n"), "profile.app.inactive_warning", "between 24h and 2160h"},
		{"profile restore", vaulted("", "inactive_restore = \"anyone\"\n"), "profile.app.inactive_restore", "is not one of"},
		{"profile warning in force", vaulted("app_inactive_after = \"2160h\"\n", "inactive_after = \"300h\"\n"), "profile.app.inactive_warning", "must be shorter than the limit in force"},
		{"proxy account", "[vault.policy]\ninactive_lock_after = \"2160h\"\n" + minimalTOML, "vault.policy.inactive_lock_after", "vault or standalone"},
		{"proxy apps", "[vault.policy]\napp_inactive_after = \"2160h\"\n" + minimalTOML, "vault.policy.app_inactive_after", "vault or standalone"},
		{"proxy warning", "[vault.policy]\ninactive_warning = \"off\"\n" + minimalTOML, "vault.policy.inactive_warning", "vault or standalone"},
		{"no copy", testVaultMode + "[vault.policy]\napp_inactive_after = \"720h\"\n" + minimalTOML, "profile.app.inactive_after", "needs cache.mode = replica"},
		{"no copy own", testVaultMode + withProfile("inactive_after = \"720h\"\n"), "profile.app.inactive_after", "needs cache.mode = replica"},
		{"honeypot", testVaultMode + withProfile("mode = \"honeypot\"\ninactive_after = \"720h\"\n"), "profile.app.inactive_after", "needs mode = proxy"},
		{"proxy profile", withProfile("inactive_restore = \"admin\"\n"), "profile.app.inactive_restore", "vault or standalone"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want %q at %s; errors=%v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
	// Off by default, and the bounds pass.
	for name, body := range map[string]string{
		"default":          vaulted("", ""),
		"bounds":           vaulted("inactive_lock_after = \"2160h\"\napp_inactive_after = \"87600h\"\ninactive_warning = \"2159h\"\n", "inactive_after = \"off\"\ninactive_warning = \"off\"\ninactive_restore = \"admin\"\n"),
		"profile":          vaulted("", "inactive_after = \"720h\"\ninactive_warning = \"24h\"\ninactive_restore = \"self\"\n"),
		"no copy, off":     testVaultMode + "[vault.policy]\napp_inactive_after = \"720h\"\n" + withProfile("inactive_after = \"off\"\n"),
		"honeypot, common": testVaultMode + "[vault.policy]\napp_inactive_after = \"720h\"\n" + withProfile("mode = \"honeypot\"\n"),
	} {
		rep := validate(mustLoad(t, body))
		for _, i := range rep.Errors {
			if strings.Contains(i.Path, "inactive") {
				t.Errorf("%s: %s: %s", name, i.Path, i.Msg)
			}
		}
	}
}

// TestProfile_AppInactive: the value of an application overrides only the
// common value for applications; off removes the rule of the application
// (SPEC §34.1).
func TestProfile_AppInactive(t *testing.T) {
	t.Parallel()
	pol := &VaultPolicy{AppInactiveAfter: Duration(720 * time.Hour)}
	for _, tc := range []struct {
		name                string
		after, warning      string
		polWarning          string
		wantAfter, wantWarn time.Duration
	}{
		{"common", "", "", "", 720 * time.Hour, InactiveWarningDefault},
		{"own", "100h", "", "", 100 * time.Hour, InactiveWarningDefault},
		{"off", "off", "", "", 0, InactiveWarningDefault},
		{"own warning", "", "48h", "", 720 * time.Hour, 48 * time.Hour},
		{"warning off", "", "off", "", 720 * time.Hour, 0},
		{"common warning off", "", "", "off", 720 * time.Hour, 0},
		{"common warning", "", "", "72h", 720 * time.Hour, 72 * time.Hour},
	} {
		p := &Profile{InactiveAfter: tc.after, InactiveWarning: tc.warning}
		pol.InactiveWarning = tc.polWarning
		after, warn := p.AppInactive(pol)
		if after != tc.wantAfter || warn != tc.wantWarn {
			t.Errorf("%s: %s %s, want %s %s", tc.name, after, warn, tc.wantAfter, tc.wantWarn)
		}
	}
	if (&Profile{}).InactiveRestoreBy() != InactiveRestoreSelf || (&Profile{InactiveRestore: "admin"}).InactiveRestoreBy() != InactiveRestoreAdmin {
		t.Error("restore by")
	}
}
