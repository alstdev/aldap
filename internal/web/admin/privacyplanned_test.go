package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// mockupPass is a pass of deletion of the mockups.
func mockupPass(d int) time.Time { return time.Date(2026, 12, d, 3, 0, 0, 0, time.Local) }

// mockupDay is a day the access was closed or the user marked.
func mockupDay(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 10, 0, 0, 0, time.Local)
}

// samplePlanned is the planned deletion of the mockup of the list: three
// steps of the next 7 days and a held pass of 27 accounts.
func samplePlanned() core.PlannedView {
	return core.PlannedView{
		Items: []core.Planned{
			{ID: "k1", Account: "p.shevchenko", Name: "Petro Shevchenko", Cause: core.CauseAccess, Since: mockupDay(2026, 11, 15),
				Step: core.StepSecrets, Days: 30, Rule: core.RuleGrace, Due: mockupPass(15), At: mockupPass(15)},
			{ID: "k2", Account: "m.tkachenko", Name: "Maria Tkachenko", Cause: core.CauseAccess, Since: mockupDay(2023, 12, 17),
				Step: core.StepAnonymise, Days: 1095, Rule: core.RuleAnonymise, Due: mockupPass(17), At: mockupPass(17)},
			{ID: "k3", Account: "a.kravets", Name: "Andrii Kravets", DirID: "u-kravets", Cause: core.CauseMarked, Since: mockupDay(2026, 11, 19),
				Step: core.StepAnonymise, Days: 30, Rule: core.RuleGrace, Due: mockupPass(19), At: mockupPass(19)},
		},
		Held: &core.HeldDeletion{Count: 27, Token: "t1", At: mockupPass(15)},
		Next: mockupPass(15), PostponeMax: 30, MassGuard: 20,
	}
}

// heldPeople are the people of the mockup of a held pass.
var heldPeople = [][2]string{
	{"Anna Bilyk", "a.bilyk"}, {"Bohdan Chornyi", "b.chornyi"}, {"Daria Fedorenko", "d.fedorenko"}, {"Denys Holub", "d.holub"},
	{"Halyna Hrytsenko", "h.hrytsenko"}, {"Ihor Kravets", "i.kravets"}, {"Kateryna Lytvyn", "k.lytvyn"}, {"Lev Moroz", "l.moroz"},
	{"Marta Oliinyk", "m.oliinyk"}, {"Mykola Pavlenko", "m.pavlenko"}, {"Oksana Rudenko", "o.rudenko"}, {"Oleh Savchuk", "o.savchuk"},
	{"Pavlo Tkachenko", "p.tkachenko"}, {"Roman Usenko", "r.usenko"}, {"Sofia Vasylenko", "s.vasylenko"}, {"Stepan Yatsenko", "s.yatsenko"},
	{"Tetiana Zaiets", "t.zaiets"}, {"Vasyl Zhuk", "v.zhuk"}, {"Viktoria Andriienko", "v.andriienko"}, {"Yurii Babenko", "y.babenko"},
	{"Zoryana Danylko", "z.danylko"},
}

// sampleHeld is the planned deletion of the mockup of a held pass: 21
// steps due at the pass of 15 December.
func sampleHeld() core.PlannedView {
	v := core.PlannedView{Items: []core.Planned{}, Next: mockupPass(16), PostponeMax: 30, MassGuard: 20}
	h := &core.HeldDeletion{Count: len(heldPeople), Token: "t2", At: mockupPass(15)}
	for i, who := range heldPeople {
		s := core.Planned{ID: "h" + who[1], Account: who[1], Name: who[0], At: mockupPass(15), Due: mockupPass(15)}
		switch i % 3 {
		case 0:
			s.Cause, s.Since, s.Step, s.Days, s.Rule = core.CauseAccess, mockupDay(2026, 11, 15), core.StepSecrets, 30, core.RuleGrace
		case 1:
			s.Cause, s.Since, s.Step, s.Days, s.Rule = core.CauseMarked, mockupDay(2026, 11, 15), core.StepAnonymise, 30, core.RuleGrace
		default:
			s.Cause, s.Since, s.Step, s.Days, s.Rule = core.CauseAccess, mockupDay(2023, 12, 15), core.StepAnonymise, 1095, core.RuleAnonymise
		}
		h.Items = append(h.Items, s)
		v.Items = append(v.Items, s)
	}
	v.Held = h
	return v
}

// postponeGet is the address of the form to postpone as a browser requests
// it: without the fragment.
func postponeGet(id string) string { return strings.TrimSuffix(postponeHref(id), "#pp-h") }

// plannedEnv is a signed-in administrator of a core with the planned
// deletion of view.
func plannedEnv(t *testing.T, lang string, view core.PlannedView) *env {
	t.Helper()
	e := privacyEnv(t, lang)
	e.core.set(func(f *fakeCore) { f.privacy.planned = view })
	return e
}

// TestPlanned_MatchesMockup compares the list with the form to postpone
// and the confirmation of a held pass with their mockups in both
// languages (SPEC §27.5).
func TestPlanned_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := plannedEnv(t, lang, samplePlanned())
		e.now = mockupToday
		r := e.get(postponeGet("k1"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: list %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/planned", r.body)
		sameText(t, lang+"/admin-privacy-planned.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-planned.html"),
			nil, []string{skipLink[lang]})

		e = plannedEnv(t, lang, sampleHeld())
		e.now = mockupPass(15).Add(7 * time.Hour)
		r = e.get(pathPlannedHeld)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: held %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/planned_held", r.body)
		sameText(t, lang+"/admin-privacy-planned-held.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-planned-held.html"),
			nil, []string{skipLink[lang]})
	}
}

// TestPlanned_List: the list without steps, with steps due and with a
// postponement; the form opens only for a step of the list.
func TestPlanned_List(t *testing.T) {
	t.Parallel()
	e := plannedEnv(t, "en", core.PlannedView{Items: []core.Planned{}, PostponeMax: 30, MassGuard: 20})
	r := e.get(pathPlanned)
	if r.Code != http.StatusOK {
		t.Fatalf("empty: %d", r.Code)
	}
	e.has(r, "planned.none")
	e.hasNot(r, "planned.held_check", "planned.form.days")

	v := sampleHeld()
	v.Items = append(v.Items, samplePlanned().Items...)
	v.Items[0].At = mockupPass(14)
	v.Items[len(v.Items)-1].Postponed = &core.Postponement{Until: mockupPass(19), Reason: "Inspection of the archive", By: testUser, At: testNow}
	v.Held.Items, v.Held.Count = v.Held.Items[1:], len(v.Held.Items)-1
	e = plannedEnv(t, "en", v)
	e.now = mockupPass(15).Add(time.Hour)
	r = e.get(pathPlanned)
	if r.Code != http.StatusOK {
		t.Fatalf("list: %d", r.Code)
	}
	// Not run: the step of 14 December left out of the held list and the
	// step of p.shevchenko due at the pass of 15 December.
	if strings.Count(r.body, e.text("planned.held_row")) != len(v.Held.Items) || strings.Count(r.body, e.text("planned.not_run")) != 2 {
		t.Errorf("states of the steps due:\n%s", r.body)
	}
	if !strings.Contains(r.body, "Postponed until 19 Dec 2026: Inspection of the archive") {
		t.Errorf("no postponement:\n%s", r.body)
	}
	if !strings.Contains(r.body, `href="/privacy/planned/held"`) || !strings.Contains(r.body, "Deletion held: 20 accounts") {
		t.Errorf("no banner of the held pass:\n%s", r.body)
	}
	e.hasNot(r, "planned.form.days", "planned.waits")
	v.Items[0].Waits, v.Items[len(v.Items)-1].Waits = true, true
	w := plannedEnv(t, "en", v)
	w.now = e.now
	if r := w.get(pathPlanned); strings.Count(r.body, w.text("planned.waits")) != 2 || strings.Count(r.body, w.text("planned.not_run")) != 1 {
		t.Errorf("states of the steps that wait:\n%s", r.body)
	}

	// A step no longer planned: the list says the state changed.
	r = e.get(postponeGet("gone"))
	if r.Code != http.StatusOK {
		t.Fatalf("gone: %d", r.Code)
	}
	e.has(r, "done.changed")
	e.hasNot(r, "planned.form.days")
	if r := e.get(pathPlanned + "?postpone=" + url.QueryEscape("a/b")); r.Code != http.StatusNotFound {
		t.Errorf("malformed id: %d", r.Code)
	}
}

// TestPlanned_Postpone: a postponement reaches the core with the days and
// the reason; a wrong field keeps the form with its message.
func TestPlanned_Postpone(t *testing.T) {
	t.Parallel()
	e := plannedEnv(t, "en", samplePlanned())
	e.now = mockupToday
	r := e.act(pathPlannedPostpone, url.Values{"id": {"k2"}, "days": {"14"}, "reason": {"  Dispute about the archive\r\n"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathPlanned+"?notice=postponed" {
		t.Fatalf("postpone: %d %q", r.Code, r.Header().Get("Location"))
	}
	if !slices.Equal(e.core.privacyState().postponed, []string{"k2 Dispute about the archive"}) || e.core.called("postpone k2 14") != 1 {
		t.Fatalf("core: %v", e.core.privacyState().postponed)
	}
	r = e.get(pathPlanned + "?notice=postponed")
	e.has(r, "done.postponed")

	cases := []struct {
		name         string
		days, reason string
		daysError    bool
		reasonError  bool
		core         bool
	}{
		{"zero days", "0", "Dispute", true, false, false},
		{"not a number", "ten", "Dispute", true, false, false},
		{"over the bound", "31", "Dispute", true, false, true},
		{"no reason", "5", "  ", false, true, false},
		{"long reason", "5", strings.Repeat("a", core.PostponeReasonMaxLen+1), false, true, false},
		{"control character", "5", "a\x00b", false, true, false},
		{"both", "", "", true, true, false},
	}
	for _, tc := range cases {
		before := e.core.called("postpone k1")
		r := e.act(pathPlannedPostpone, url.Values{"id": {"k1"}, "days": {tc.days}, "reason": {tc.reason}})
		if r.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", tc.name, r.Code)
			continue
		}
		if got := strings.Contains(r.body, e.text("planned.form.days_error", "n", 30)); got != tc.daysError {
			t.Errorf("%s: days error %v", tc.name, got)
		}
		if got := strings.Contains(r.body, e.text("planned.form.reason_error", "n", core.PostponeReasonMaxLen)); got != tc.reasonError {
			t.Errorf("%s: reason error %v", tc.name, got)
		}
		if reached := e.core.called("postpone k1") > before; reached != tc.core {
			t.Errorf("%s: reached the core %v", tc.name, reached)
		}
		if !strings.Contains(r.body, `id="pp-h"`) {
			t.Errorf("%s: the form is gone", tc.name)
		}
	}
	r = e.act(pathPlannedPostpone, url.Values{"id": {"gone"}, "days": {"5"}, "reason": {"Dispute"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathPlanned+"?notice=changed" {
		t.Errorf("unknown step: %d %q", r.Code, r.Header().Get("Location"))
	}
	for _, id := range []string{"", "a/b"} {
		if r := e.act(pathPlannedPostpone, url.Values{"id": {id}, "days": {"5"}, "reason": {"Dispute"}}); r.Code != http.StatusBadRequest {
			t.Errorf("id %q: %d", id, r.Code)
		}
	}
}

// TestPlanned_Confirm: a held pass runs only with a valid 2FA code and the
// token of the list shown; a list changed meanwhile is not run.
func TestPlanned_Confirm(t *testing.T) {
	t.Parallel()
	e := plannedEnv(t, "en", sampleHeld())
	e.now = mockupPass(15).Add(time.Hour)
	for _, code := range []string{"", "12ab56", "000000"} {
		r := e.act(pathPlannedConfirm, url.Values{"token": {"t2"}, "code": {code}})
		if r.Code != http.StatusForbidden || !strings.Contains(r.body, e.text("dir.code.refused")) || !strings.Contains(r.body, `id="bk-h"`) {
			t.Errorf("code %q: %d", code, r.Code)
		}
	}
	if e.core.privacyState().confirmed != 0 {
		t.Fatal("a refused code ran the pass")
	}
	r := e.act(pathPlannedConfirm, url.Values{"token": {"old"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathPlanned+"?notice=changed" {
		t.Errorf("old token: %d %q", r.Code, r.Header().Get("Location"))
	}
	stale := func(v bool) {
		e.core.mu.Lock()
		defer e.core.mu.Unlock()
		e.core.privacy.stale = v
	}
	stale(true)
	r = e.act(pathPlannedConfirm, url.Values{"token": {"t2"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathPlanned+"?notice=copies-stale" || e.core.privacyState().confirmed != 0 {
		t.Errorf("copies out of date: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(pathPlanned+"?notice=copies-stale"), "done.copies_stale")
	stale(false)
	r = e.act(pathPlannedConfirm, url.Values{"token": {"t2"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathPlanned+"?notice=deletion-done" || e.core.privacyState().confirmed != 1 {
		t.Fatalf("confirm: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(pathPlanned+"?notice=deletion-done"), "done.deletion_done")
	// The list ran: the page of the held pass leads back to the list.
	if r := e.get(pathPlannedHeld); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathPlanned+"?notice=changed" {
		t.Errorf("held after the run: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.act(pathPlannedConfirm, url.Values{"token": {"t2"}, "code": {testCode}}); r.Header().Get("Location") != pathPlanned+"?notice=changed" {
		t.Errorf("second confirmation: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.act(pathPlannedConfirm, url.Values{"code": {testCode}}); r.Code != http.StatusBadRequest {
		t.Errorf("no token: %d", r.Code)
	}

	// A step postponed meanwhile is not run: the list says so.
	v := sampleHeld()
	v.Held.Items[0].Postponed = &core.Postponement{Until: mockupPass(20), Reason: "Dispute", By: testUser, At: testNow}
	e = plannedEnv(t, "en", v)
	r = e.act(pathPlannedConfirm, url.Values{"token": {"t2"}, "code": {testCode}})
	if r.Header().Get("Location") != pathPlanned+"?notice=deletion-partial" {
		t.Errorf("partial: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(pathPlanned+"?notice=deletion-partial"), "done.deletion_partial")
}

// TestPlanned_Access: the pages answer 404 without the section and 403
// below an administrator, and the forms do not reach the core then.
func TestPlanned_Access(t *testing.T) {
	t.Parallel()
	pages := []string{pathPlanned, pathPlannedHeld}
	forms := []struct {
		path string
		form url.Values
		call string
	}{
		{pathPlannedPostpone, url.Values{"id": {"k1"}, "days": {"5"}, "reason": {"Dispute"}}, "postpone"},
		{pathPlannedConfirm, url.Values{"token": {"t1"}, "code": {testCode}}, "confirm-held"},
	}
	e := newEnv(t)
	e.signIn()
	for _, p := range pages {
		if r := e.get(p); r.Code != http.StatusNotFound {
			t.Errorf("GET %s without the section: %d", p, r.Code)
		}
	}
	for _, f := range forms {
		if r := e.act(f.path, clone(f.form)); r.Code != http.StatusNotFound || e.core.called(f.call) != 0 {
			t.Errorf("POST %s without the section: %d", f.path, r.Code)
		}
	}
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := newEnv(t).withPrivacy()
		e.core.set(func(f *fakeCore) { f.privacy.planned = samplePlanned() })
		e.core.role = role
		e.signIn()
		for _, p := range pages {
			if r := e.get(p); r.Code != http.StatusForbidden {
				t.Errorf("GET %s as %s: %d", p, role, r.Code)
			}
		}
		for _, f := range forms {
			if r := e.act(f.path, clone(f.form)); r.Code != http.StatusForbidden || e.core.called(f.call) != 0 {
				t.Errorf("POST %s as %s: %d", f.path, role, r.Code)
			}
		}
	}
	// A form without the token of the session never reaches the core.
	e = plannedEnv(t, "en", samplePlanned())
	for _, f := range forms {
		form := clone(f.form)
		form.Set("csrf", "wrong")
		if r := e.act(f.path, form); r.Code == http.StatusSeeOther || e.core.called(f.call) != 0 {
			t.Errorf("POST %s with a wrong token: %d", f.path, r.Code)
		}
	}
}

// TestUserLog_Deletion: the steps of the planned deletion read as what
// was deleted, done by the system.
func TestUserLog_Deletion(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.core.set(func(f *fakeCore) {
		f.privacy.log["o.koval"] = []core.LogEntry{
			{Time: testNow, Action: core.LogDelete, What: []string{"anonymise"}, Purpose: core.PurposeRecords},
			{Time: testNow, Action: core.LogDelete, What: []string{"secrets"}, Purpose: core.PurposeRecords},
		}
		f.privacy.logTotal = 0
	})
	r := e.get(dirUserHref(idKoval))
	e.has(r, "log.delete_secrets", "log.anonymise")
}
