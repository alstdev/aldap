package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

func percent(n int) *int { return &n }

// everyAlert has one alert of each cause, two of the attacks.
var everyAlert = []core.Alert{
	{Cause: core.AlertDirectory, Since: testNow.Add(-time.Hour), Object: "corp-ad"},
	{Cause: core.AlertStoreLocked, Since: testNow.Add(-time.Hour), Reason: "keyholder_connect"},
	{Cause: core.AlertBackup, Since: testNow.Add(-26 * time.Hour), Reason: "write"},
	{Cause: core.AlertLockdown, Since: testNow.Add(-time.Hour)},
	{Cause: core.AlertAttack, Since: testNow.Add(-time.Hour), Object: "spray", Accounts: 14, Addresses: 3},
	{Cause: core.AlertAttack, Since: testNow.Add(-time.Minute), Object: "enumeration", Accounts: 9, Addresses: 1},
	{Cause: core.AlertDisk, Since: testNow.Add(-time.Hour), Object: "backup", FreePercent: percent(7)},
	{Cause: "from_a_newer_core", Since: testNow.Add(-time.Hour), Object: "corp-other"},
}

// TestAlerts_Overview covers TESTING.md 446 on the pages: the role admin
// sees what each alert is about and a link to where its cause is removed,
// the roles below it the name, the time and whom to tell.
func TestAlerts_Overview(t *testing.T) {
	t.Parallel()
	titles := []string{"overview.alert.directory", "overview.alert.store", "overview.alert.backup", "overview.alert.lockdown", "overview.alert.attack",
		"overview.alert.disk", "overview.alert.unknown", "overview.held.title"}
	for _, role := range []string{core.RoleAdmin, core.RoleOperator, core.RoleViewer} {
		e := actionEnv(t, role)
		e.core.set(func(f *fakeCore) { f.alerts, f.overview.Replicas[0].Held = everyAlert, true })
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", role, r.Code)
		}
		webtest.CheckNoInline(t, role, r.body)
		e.has(r, titles...)
		if role == core.RoleAdmin {
			e.hasNot(r, "overview.alert.tell")
			for _, want := range []string{"«corp-ad»", "14 accounts, 3 addresses", "9 accounts, 1 address", "Backups: 7% is free", `href="#ds-h"`, `href="#st-h"`, `href="#bk-h"`,
				`href="/locks#pm-h"`, `href="/locks#sp-h"`, `href="` + editHref("store.backup.keep") + `"`, `href="/sync?app=`} {
				if !strings.Contains(r.body, want) {
					t.Errorf("%s: the page lacks %q", role, want)
				}
			}
			continue
		}
		if n := strings.Count(r.body, e.text("overview.alert.tell")); n != len(titles) {
			t.Errorf("%s: %d alerts say whom to tell, want %d", role, n, len(titles))
		}
		for _, no := range []string{"corp-", "14 accounts", "7%", "#ds-h", "/locks#", "/settings", "/sync", "keyholder"} {
			if strings.Contains(r.body, no) {
				t.Errorf("%s: the page has %q", role, no)
			}
		}
	}
}

// TestAlerts_Menu: every page marks «Overview» while an alert holds.
func TestAlerts_Menu(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleAdmin, core.RoleOperator, core.RoleViewer} {
		e := actionEnv(t, role)
		mark := `aria-label="` + e.text("nav.alert") + `"`
		for _, page := range []string{pathHome, pathUsers, pathLocks, pathEvents} {
			if r := e.get(page); strings.Contains(r.body, mark) {
				t.Errorf("%s: %s has the mark without an alert", role, page)
			}
		}
		e.core.set(func(f *fakeCore) { f.alerts = everyAlert[3:4] })
		for _, page := range []string{pathHome, pathUsers, pathLocks, pathEvents} {
			if r := e.get(page); strings.Count(r.body, mark) != 1 {
				t.Errorf("%s: %s has %d marks", role, page, strings.Count(r.body, mark))
			}
		}
	}
}

// TestAlerts_Refused: a directory that refuses the service account has
// the banner of the refusal, not a second one.
func TestAlerts_Refused(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.overview.Upstreams[0].Refused, f.overview.Upstreams[0].Servers[0].State = true, "refused"
		f.alerts = []core.Alert{{Cause: core.AlertDirectory, Since: testNow, Object: f.overview.Upstreams[0].Name, Reason: "refused"}}
	})
	r := e.get(pathHome)
	e.has(r, "overview.refused.title")
	e.hasNot(r, "overview.alert.directory")
}

// TestAlerts_CopyOfTheFuture: a copy named with a time still to come has a
// title and a text of its own, on the alarm and on the card.
func TestAlerts_CopyOfTheFuture(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.overview.Store.Backup = &core.StoreBackup{Every: "24h0m0s", Keep: 7, Last: ptr(testNow.Add(-time.Hour)), Ahead: 1}
		f.alerts = []core.Alert{{Cause: core.AlertBackup, Since: testNow, Reason: "ahead"}}
	})
	r := e.get(pathHome)
	e.has(r, "overview.alert.backup_ahead", "overview.backup.ahead")
	e.hasNot(r, "overview.alert.backup")
	if n := strings.Count(r.body, e.text("overview.backup.ahead")); n != 2 {
		t.Errorf("the text is on the page %d times", n)
	}
}
