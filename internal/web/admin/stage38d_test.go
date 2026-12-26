package admin

import (
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestStage38d_ToleranceOnOverview: codes of 2FA that work longer than
// their 30 seconds are among the weaker settings, with what to do (SPEC
// §43.2, TESTING.md 472).
func TestStage38d_ToleranceOnOverview(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	r := e.get(pathHome)
	e.hasNot(r, "overview.weaker.totp_tolerance")
	e.core.set(func(f *fakeCore) { f.overview.Warnings = []core.SettingWarning{{Key: "totp.tolerance"}} })
	r = e.get(pathHome)
	e.has(r, "overview.weaker.totp_tolerance")
	if !strings.Contains(r.body, "<code>[totp] tolerance = 1</code>") {
		t.Error("the overview does not name the key")
	}
}

// TestStage38d_OldCiphersOnOverview: old cipher suites are among the weaker
// settings, for all listeners and for one application by its name (SPEC
// §43.3, TESTING.md 473).
func TestStage38d_OldCiphersOnOverview(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.hasNot(e.get(pathHome), "overview.weaker.legacy_ciphers")
	e.core.set(func(f *fakeCore) {
		f.overview.Warnings = []core.SettingWarning{{Key: "tls.legacy_ciphers"}, {Key: "profile.wiki.tls.legacy_ciphers"}}
	})
	r := e.get(pathHome)
	e.has(r, "overview.weaker.legacy_ciphers")
	for _, want := range []string{
		"<code>[tls] legacy_ciphers = true</code>", "<code>profile.wiki.tls.legacy_ciphers = true</code>",
		e.text("overview.weaker.legacy_ciphers_app", "app", "wiki"),
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the overview lacks %q", want)
		}
	}
}
