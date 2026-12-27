package admin

import (
	"html"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestStage38h_LogsOnOverview: events kept for less than a year and no copy
// of them on another system are among the weaker settings, with what to do;
// the page of compliance leads to the setting that is missing (SPEC §47.6).
func TestStage38h_LogsOnOverview(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.hasNot(e.get(pathHome), "overview.weaker.short_history", "overview.weaker.no_receiver")
	e.core.set(func(f *fakeCore) {
		f.overview.Warnings = []core.SettingWarning{{Key: "privacy.signin_history_days", Message: "x"}, {Key: "events.syslog", Message: "x"}}
	})
	r := e.get(pathHome)
	e.has(r, "overview.weaker.short_history", "overview.weaker.no_receiver")
	for _, want := range []string{"<code>[privacy] signin_history_days</code>", "<code>[events.syslog], [[events.webhook]]</code>"} {
		if !strings.Contains(html.UnescapeString(r.body), want) {
			t.Errorf("the overview does not name %s", want)
		}
	}

	e = privacyEnv(t, "en")
	e.core.set(func(f *fakeCore) {
		f.privacy.breaches.compliance = core.Compliance{Items: []core.ComplianceItem{{ID: core.CheckLogs, State: core.StateAction, Reasons: []string{"no_receiver"}}}}
	})
	r = e.get(pathCompliance)
	e.has(r, "compliance.logs.no_receiver")
	e.hasNot(r, "compliance.logs.short_term")
	if want := `href="` + editHref("events.syslog.enabled") + `"`; !strings.Contains(html.UnescapeString(r.body), want) {
		t.Errorf("the page of compliance does not lead to the receivers: want %s", want)
	}
}
