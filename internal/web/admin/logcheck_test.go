package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestLogCheck_Page covers TESTING.md 453 in the console: the page tells
// why no seal is written, what the last check found and whom it is about.
func TestLogCheck_Page(t *testing.T) {
	t.Parallel()
	e := breachEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.seals = core.LogSeals{State: core.SealNotSet} })
	r := e.get(pathLogCheck)
	if r.Code != http.StatusOK {
		t.Fatalf("page: %d", r.Code)
	}
	webtest.CheckNoInline(t, "logcheck", r.body)
	e.has(r, "logcheck.not_set.title", "logcheck.state.none", "logcheck.submit", "privacy.section.log")
	if !strings.Contains(r.body, "privacy.seal_dir") || strings.Contains(r.body, "<table") {
		t.Errorf("without a check: %s", r.body)
	}

	at := testNow.Add(-26 * time.Hour)
	e.core.set(func(f *fakeCore) {
		f.seals = core.LogSeals{State: core.SealUnavailable, Last: "2026-07-14", Check: &core.LogCheck{Checked: testNow, Seals: core.SealUnavailable,
			Logs: []core.LogChecked{{Log: "actions", Records: 40}, {Log: "signin_history", Records: 1200, Unfinished: 6, Noted: 12, NotedAt: &at}, {Log: "events", Records: 77, Lost: 5}, {Log: "a-new-log", Records: 1}},
			Mismatches: []core.LogMismatch{
				{Log: "actions", Reason: "changed", Number: 17, Time: &at, Account: "j.smith", Seal: "2026-07-13"},
				{Log: "directory", Reason: "missing", Number: 3, To: 9},
				{Log: "values", Reason: "early", Number: 1, Seal: "2026-07-13T09:30:05Z"},
				{Log: "card_values", Reason: "ahead"},
				{Log: "seals", Reason: "a-new-reason"},
			}}}
	})
	r = e.get(pathLogCheck)
	e.has(r, "logcheck.unavailable.title", "logcheck.state.bad", "logcheck.without_seals", "logcheck.log.actions", "logcheck.log.directory", "logcheck.log.seals",
		"logcheck.log.values", "logcheck.log.card_values", "logcheck.log.signin_history", "logcheck.log.events", "logcheck.reason.early", "logcheck.reason.ahead",
		"logcheck.reason.changed", "logcheck.reason.missing", "logcheck.next", "logcheck.compared", "logcheck.col.unfinished", "logcheck.unfinished", "logcheck.col.lost", "logcheck.col.noted", "logcheck.noted")
	for _, want := range []string{"14 Jul 2026", "13 Jul 2026", "No. 17", "j.smith", "one of No. 3–9", "<td>1200</td><td>6</td><td>0</td><td>12, the last 9 Dec, 08:45</td>", "<td>77</td><td>0</td><td>5</td><td>0</td>", "a-new-log", "a-new-reason"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// A log that cannot be read is neither a match nor a mismatch.
	e.core.set(func(f *fakeCore) {
		f.seals = core.LogSeals{Last: "2026-07-14", Check: &core.LogCheck{Checked: testNow, Unchecked: []string{"signin_history", "a-new-log"}, Logs: []core.LogChecked{{Log: "actions", Records: 1}}}}
	})
	r = e.get(pathLogCheck)
	e.has(r, "logcheck.state.unchecked", "logcheck.unread.title", "logcheck.unread.text", "logcheck.log.signin_history")
	e.hasNot(r, "logcheck.state.ok", "logcheck.state.bad", "logcheck.mismatch", "logcheck.next")
	if !strings.Contains(r.body, "<li>a-new-log</li>") {
		t.Error("the page does not name every log that was not read")
	}
	// Beside a mismatch both are said, and an unreadable file or record of
	// the last seal has words of its own.
	e.core.set(func(f *fakeCore) {
		f.seals.Check.Mismatches = []core.LogMismatch{{Log: "events", Reason: "unreadable"}, {Log: "seals", Reason: "unreadable"}, {Log: "actions", Reason: "unreadable"}}
	})
	r = e.get(pathLogCheck)
	e.has(r, "logcheck.state.bad", "logcheck.unread.title", "logcheck.mismatch", "logcheck.reason.unreadable", "logcheck.reason.unreadable_file", "logcheck.reason.unreadable_seal")
	e.hasNot(r, "logcheck.state.unchecked")

	e.core.set(func(f *fakeCore) {
		f.seals = core.LogSeals{Last: "2026-07-14", Check: &core.LogCheck{Checked: testNow, OK: true, Logs: []core.LogChecked{{Log: "actions", Records: 1}}}}
	})
	r = e.get(pathLogCheck)
	e.has(r, "logcheck.state.ok")
	e.has(r, "logcheck.compared")
	e.hasNot(r, "logcheck.not_set.title", "logcheck.unavailable.title", "logcheck.next", "logcheck.col.unfinished", "logcheck.unfinished", "logcheck.col.lost", "logcheck.col.noted", "logcheck.noted")
}

// TestLogCheck_Verify: the button checks at once and the page says what
// came of it.
func TestLogCheck_Verify(t *testing.T) {
	t.Parallel()
	e := breachEnv(t, "en")
	for _, tt := range []struct {
		check    *core.LogCheck
		to, text string
	}{
		{&core.LogCheck{OK: true, Checked: testNow}, pathLogCheck + "?notice=log-matches", doneKeys["log-matches"]},
		{&core.LogCheck{Checked: testNow, Mismatches: []core.LogMismatch{{Log: "seals", Reason: "gone"}}}, pathLogCheck, "logcheck.mismatch"},
		{&core.LogCheck{Checked: testNow, Unchecked: []string{"values"}}, pathLogCheck, "logcheck.unread.title"},
	} {
		e.core.set(func(f *fakeCore) { f.seals.Check = tt.check })
		r := e.act(pathLogVerify, nil)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != tt.to {
			t.Fatalf("%s: %d %q", tt.text, r.Code, r.Header().Get("Location"))
		}
		r = e.get(tt.to)
		e.has(r, tt.text)
		if ok := strings.Contains(r.body, "alert-ok"); ok != tt.check.OK {
			t.Errorf("%s: shown as a success: %v", tt.text, ok)
		}
	}
	// A mismatch is never shown beside a success, whatever the address says.
	e.hasNot(e.get(pathLogCheck+"?notice=log-matches"), doneKeys["log-matches"])
	if n := e.core.called("log verify"); n != 3 {
		t.Errorf("%d checks, want 3", n)
	}
	// A locked store: no check, and the page says why.
	e.core.set(func(f *fakeCore) { f.failLogVerify = core.ErrStoreLocked })
	r := e.act(pathLogVerify, nil)
	if r.Code != http.StatusServiceUnavailable || strings.Contains(r.body, "alert-ok") {
		t.Errorf("a locked store: %d", r.Code)
	}
	e.has(r, "logcheck.locked", "logcheck.submit")
	e.core.set(func(f *fakeCore) { f.failLogVerify = nil })
	// Without the token of the session nothing is checked.
	if r := e.post(pathLogVerify, url.Values{}); r.Code != http.StatusForbidden {
		t.Errorf("without a token: %d", r.Code)
	}
	if n := e.core.called("log verify"); n != 4 {
		t.Errorf("%d checks, want 4", n)
	}
}

// TestLogCheck_Access: the page is of the role admin, and it opens also
// without the personal data section, where the menu has no way to it but
// the alert of the overview leads there.
func TestLogCheck_Access(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := actionEnv(t, role)
		if r := e.get(pathLogCheck); r.Code != http.StatusForbidden {
			t.Errorf("%s: %d", role, r.Code)
		}
		if r := e.act(pathLogVerify, nil); r.Code != http.StatusForbidden || e.core.called("log verify") != 0 {
			t.Errorf("%s: the check %d", role, r.Code)
		}
	}
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.alerts = []core.Alert{{Cause: core.AlertSeal, Since: testNow, Reason: core.SealNotSet}, {Cause: core.AlertSeal, Since: testNow, Reason: core.SealMismatch},
			{Cause: core.AlertSeal, Since: testNow, Reason: core.SealLost, Object: "events"}, {Cause: core.AlertSeal, Since: testNow, Reason: core.SealUnchecked, Object: "values"}}
	})
	r := e.get(pathHome)
	e.has(r, "overview.alert.seal", "overview.alert.seal_not_set", "overview.alert.seal_mismatch", "overview.alert.seal_open")
	en := e.h.Renderer().Bundle().Catalog("en")
	if want := en.T("overview.alert.seal_lost", "log", en.T("logcheck.log.events")); !strings.Contains(r.body, want) {
		t.Errorf("the alert does not name the log with lost records: want %q", want)
	}
	if want := en.T("overview.alert.seal_unchecked", "log", en.T("logcheck.log.values")); !strings.Contains(r.body, want) {
		t.Errorf("the alert does not name the log that cannot be read: want %q", want)
	}
	if !strings.Contains(r.body, `href="`+pathLogCheck+`"`) {
		t.Error("the alert does not lead to the page")
	}
	for reason, key := range endedReasons {
		e.core.set(func(f *fakeCore) {
			f.alerts = []core.Alert{{Cause: core.AlertEnded, Since: testNow, Reason: reason}}
		})
		e.has(e.get(pathHome), "overview.alert.ended", key)
	}
	e.core.set(func(f *fakeCore) { f.alerts = []core.Alert{{Cause: core.AlertBreached, Since: testNow}} })
	r = e.get(pathHome)
	e.has(r, "overview.alert.breached", "overview.alert.breached_text", "overview.alert.breached_open")
	if !strings.Contains(r.body, `href="`+pathSettings+`#bp-h"`) {
		t.Error("the alert does not lead to the lists")
	}
	e.core.set(func(f *fakeCore) {
		f.alerts = []core.Alert{{Cause: core.AlertTechnical, Since: testNow, Object: "wiki", Address: "192.0.2.10", Failures: 7}}
	})
	r = e.get(pathHome)
	e.has(r, "overview.alert.technical", "overview.alert.technical_open")
	cat := e.h.Renderer().Bundle().Catalog("en")
	if want := cat.T("overview.alert.technical_text", "app", "wiki", "address", "192.0.2.10", "failures", cat.N("count.wrong_passwords", 7)); !strings.Contains(r.body, want) {
		t.Errorf("the alert does not name the application, the address and the number: want %q", want)
	}
	if !strings.Contains(r.body, `href="`+pathTechLogins+`"`) {
		t.Error("the alert does not lead to the technical logins")
	}
	e.core.set(func(f *fakeCore) {
		f.alerts = []core.Alert{{Cause: core.AlertProxy, Since: testNow, Object: "portal", Address: "192.0.2.10"}}
	})
	r = e.get(pathHome)
	e.has(r, "overview.alert.proxy")
	if want := cat.T("overview.alert.proxy_text", "page", cat.T("signins.app.portal"), "address", "192.0.2.10"); !strings.Contains(r.body, want) {
		t.Errorf("the alert does not name the page and the address: want %q", want)
	}
	e.core.set(func(f *fakeCore) {
		f.alerts = []core.Alert{{Cause: core.AlertRecords, Since: testNow, Object: "corp, plant", Names: []string{"ann", "bob"}, Reason: "two_directories", Accounts: 4}}
	})
	r = e.get(pathHome)
	e.has(r, "overview.alert.records", "overview.alert.records_open")
	if want := cat.T("overview.alert.records_two_directories", "directory", "corp, plant", "names", "ann, bob", "count", "4"); !strings.Contains(r.body, want) {
		t.Errorf("the alert does not name the people: want %q", want)
	}
	for _, c := range []struct {
		alert core.Alert
		want  string
	}{
		{core.Alert{Object: "corp", Reason: "no_key", Accounts: 3}, cat.T("overview.alert.records_no_key", "directory", "corp", "count", "3")},
	} {
		c.alert.Cause, c.alert.Since = core.AlertRecords, testNow
		e.core.set(func(f *fakeCore) { f.alerts = []core.Alert{c.alert} })
		if r = e.get(pathHome); !strings.Contains(r.body, c.want) || strings.Contains(c.want, "{") {
			t.Errorf("%s: want %q", c.alert.Reason, c.want)
		}
	}
	// The reasons with a page of their own lead there under a title of their own.
	for _, c := range []struct {
		alert             core.Alert
		want, title, path string
	}{
		{core.Alert{Names: []string{"ann", "bob"}, Reason: "name_held", Accounts: 7}, cat.T("overview.alert.records_name_held", "names", "ann, bob", "count", "7"), "overview.alert.records_name_held_title", pathHeld},
		{core.Alert{Object: "cn=admins", Reason: "admins_partial", Accounts: 2}, cat.T("overview.alert.records_admins_partial", "group", "cn=admins", "count", "2"), "overview.alert.records_admins_partial_title", pathAdmins},
		{core.Alert{Object: "chat", Reason: "copy_loss", Accounts: 45}, cat.T("overview.alert.records_copy_loss", "app", "chat", "count", "45"), "overview.alert.records_copy_loss_title", pathApps},
	} {
		c.alert.Cause, c.alert.Since = core.AlertRecords, testNow
		e.core.set(func(f *fakeCore) { f.alerts = []core.Alert{c.alert} })
		r = e.get(pathHome)
		e.has(r, c.title, recordCauses[c.alert.Reason].action)
		e.hasNot(r, "overview.alert.records", "overview.alert.records_open")
		if !strings.Contains(r.body, c.want) || strings.Contains(c.want, "{") || !strings.Contains(r.body, `class="btn" href="`+c.path+`"`) {
			t.Errorf("%s: want %q and a button to %s", c.alert.Reason, c.want, c.path)
		}
	}
	for _, c := range []struct {
		alert core.Alert
		want  string
	}{
		{core.Alert{Object: "cn=admins,ou=groups", Reason: "no_role_group"}, cat.T("overview.alert.names_no_role_group", "group", "cn=admins,ou=groups")},
		{core.Alert{Object: "ou=\uff53ales", Reason: "look_alike", Accounts: 2}, cat.T("overview.alert.names_look_alike", "names", "ou=\uff53ales", "count", "2")},
	} {
		c.alert.Cause, c.alert.Since = core.AlertNames, testNow
		e.core.set(func(f *fakeCore) { f.alerts = []core.Alert{c.alert} })
		r = e.get(pathHome)
		e.has(r, "overview.alert.names", "overview.alert.names_open")
		if !strings.Contains(r.body, c.want) || strings.Contains(c.want, "{") || !strings.Contains(r.body, `href="`+pathGroupList+`"`) {
			t.Errorf("%s: want %q", c.alert.Reason, c.want)
		}
	}
	for _, c := range []struct {
		alert        core.Alert
		want, action string
		href         string
	}{
		{core.Alert{Object: "2026-12-17", Reason: "requests", Accounts: 2}, cat.T("overview.alert.term_requests", "count", "2", "date", cat.Day(time.Date(2026, 12, 17, 0, 0, 0, 0, testNow.Location()), testNow)),
			"overview.alert.term_requests_open", pathRequests},
		{core.Alert{Object: "2026-12-21T09:30:00Z", Reason: "breaches", Accounts: 1}, cat.T("overview.alert.term_breaches", "count", "1", "date", cat.DayTime(time.Date(2026, 12, 21, 9, 30, 0, 0, time.UTC).In(testNow.Location()), testNow)),
			"overview.alert.term_breaches_open", pathBreaches},
	} {
		c.alert.Cause, c.alert.Since = core.AlertTerms, testNow
		e.core.set(func(f *fakeCore) { f.alerts = []core.Alert{c.alert} })
		r = e.get(pathHome)
		e.has(r, "overview.alert.term", c.action)
		if !strings.Contains(r.body, c.want) || strings.Contains(c.want, "{") || !strings.Contains(r.body, `href="`+c.href+`"`) {
			t.Errorf("%s: want %q", c.alert.Reason, c.want)
		}
	}
	for reason, want := range map[string]string{"missing": "overview.alert.ended_missing", "other": "overview.alert.ended_other"} {
		e.core.set(func(f *fakeCore) { f.alerts = []core.Alert{{Cause: core.AlertEnded, Since: testNow, Reason: reason}} })
		e.has(e.get(pathHome), want)
	}
	r = e.get(pathLogCheck)
	if r.Code != http.StatusOK {
		t.Fatalf("without the section: %d", r.Code)
	}
	if strings.Contains(r.body, `href="`+pathRequests+`"`) {
		t.Error("the page links the section that is off")
	}
	// It is a page of its own then, without the words of the section.
	e.has(r, "logcheck.title", "logcheck.lead")
	e.hasNot(r, "privacy.title", "privacy.lead")
}
