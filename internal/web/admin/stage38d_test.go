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
