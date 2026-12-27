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

// Times of the mockups of breaches.
var (
	mockupFound   = time.Date(2026, 12, 13, 10, 30, 0, 0, time.Local)
	mockupCountAt = time.Date(2026, 12, 14, 11, 0, 0, 0, time.Local)
	mockupNewAt   = time.Date(2026, 12, 15, 9, 40, 0, 0, time.Local)
	closedFound   = time.Date(2026, 10, 2, 15, 10, 0, 0, time.Local)
	closedAt      = time.Date(2026, 10, 3, 12, 0, 0, 0, time.Local)
)

// breachTexts are the texts of the two breaches of the mockups.
var breachTexts = map[string]struct{ open, closed core.BreachFacts }{
	"uk": {
		open: core.BreachFacts{What: "Загублено ноутбук із вивантаженим списком працівників. У списку — працівники відділів продажу й логістики; диск ноутбука не зашифровано.",
			Data: "Імʼя, прізвище, посада, телефони", Whose: "Працівники відділів продажу й логістики",
			Effects: "Можливі дзвінки й листи від імені організації.", Measures: "Заблоковано обліковий запис власника ноутбука, змінено пароль, працівників попереджено."},
		closed: core.BreachFacts{What: "Посилання для встановлення пароля надіслано не тому працівнику. Лист пішов на особисту пошту іншого працівника.",
			Data: "Імʼя входу, імʼя, прізвище", Whose: "Працівник відділу кадрів",
			Effects: "Інший працівник міг установити пароль чужого облікового запису.", Measures: "Посилання відкликано, працівника попереджено.",
			Why: "Посиланням не скористалися, дані не розголошено: ризику для людини немає, тому наглядовий орган не повідомлено. Людину повідомлено."},
	},
	"en": {
		open: core.BreachFacts{What: "A laptop with an exported list of employees was lost. The list holds the employees of the sales and logistics departments; the disk of the laptop is not encrypted.",
			Data: "First name, last name, position, phones", Whose: "Employees of the sales and logistics departments",
			Effects:  "Calls and letters on behalf of the organisation are possible.", //nolint:misspell // the text of the mockup
			Measures: "The account of the owner of the laptop was blocked, the password was changed, the employees were warned."},
		closed: core.BreachFacts{What: "A password link was sent to the wrong employee. The letter went to the personal e-mail of another employee.",
			Data: "User name, given name, surname", Whose: "An employee of the HR department",
			Effects: "Another employee could set the password of someone else's account.", Measures: "The link was revoked and the employee was warned.",
			Why: "The link was not used and no data were disclosed: no risk to the person, so the authority was not notified. The person was notified."},
	},
}

// closedSummary is the summary of the closed breach of the mockups.
var closedSummary = map[string]string{
	"uk": "Посилання відкликано до того, як ним скористалися. Перед надсиланням посилання тепер звіряється адреса пошти в записі.",
	"en": "The link was revoked before anyone used it. The e-mail address of the record is now checked before a link is sent.",
}

// sampleBreaches are the breaches of the mockup of the list: one open,
// one closed.
func sampleBreaches(lang string) []core.Breach {
	open, closed := breachTexts[lang].open, breachTexts[lang].closed
	open.Found, open.People, open.Authority, open.Subjects = mockupFound, 140, core.NotifyUndecided, core.NotifyUndecided
	closed.Found, closed.People, closed.Authority, closed.Subjects = closedFound, 1, core.NotifyNot, core.NotifyDone
	at := closedAt
	return []core.Breach{
		{ID: "b1", BreachFacts: open, Created: mockupFound, CreatedBy: testUser},
		{ID: "b2", BreachFacts: closed, Created: closedFound, CreatedBy: testUser, Closed: &at, ClosedBy: testUser, Summary: closedSummary[lang]},
	}
}

// sampleCompliance is the compliance page of the mockup.
func sampleCompliance() core.Compliance {
	exported := time.Date(2026, 10, 1, 12, 0, 0, 0, time.Local)
	return core.Compliance{Items: []core.ComplianceItem{
		{ID: core.CheckController, State: core.StateDone},
		{ID: core.CheckNotice, State: core.StateAction, Published: true, Reasons: []string{core.ReasonGrace}},
		{ID: core.CheckTerms, State: core.StateDone, Terms: map[string]int{"grace_days": 30}},
		{ID: core.CheckBreached, State: core.StateDone},
		{ID: core.CheckRegister, State: core.StateAction, Exported: &exported},
		{ID: core.CheckRequests, State: core.StateAction, Requests: []core.TermCount{{Term: core.TermConsider, Count: 1, Date: "2026-12-15"}}},
		{ID: core.CheckBackup, State: core.StateUnmarked},
		{ID: core.CheckBreaches, State: core.StateDone},
		{ID: core.CheckRecipients, State: core.StateDone},
		{ID: core.CheckRead, State: core.StateAction, Published: true, Unread: 61},
		{ID: core.CheckLogs, State: core.StateDone},
	}}
}

// breachEnv is a signed-in administrator of a core with the breaches and
// the compliance page of the mockups.
func breachEnv(t *testing.T, lang string) *env {
	t.Helper()
	e := privacyEnv(t, lang)
	e.core.set(func(f *fakeCore) {
		f.privacy.breaches = fakeBreaches{items: sampleBreaches(lang), compliance: sampleCompliance(), register: []byte("# Register\n")}
	})
	return e
}

// TestBreaches_MatchesMockup compares the list, the page of an open and
// of a closed breach, the form of a new one and the compliance page with
// their mockups in both languages (SPEC §27.7, §27.8, §27.10).
func TestBreaches_MatchesMockup(t *testing.T) {
	t.Parallel()
	// The compliance page links every item that needs an action to the
	// place of its fix; the mockup draws the link of the notice only.
	fix := map[string][]string{
		"en": {skipLink["en"], "Fix", "@Fix: Requests whose term runs out"},
		"uk": {skipLink["uk"], "Виправити", "@Виправити: Запити, строк яких спливає"},
	}
	for _, lang := range []string{"en", "uk"} {
		e := breachEnv(t, lang)
		pages := []struct {
			path, mockup, tmpl string
			now                time.Time
			onlyPage           []string
		}{
			{pathBreaches, "admin-privacy-breaches.html", "breaches", mockupCountAt, []string{skipLink[lang]}},
			{breachHref("b1"), "admin-privacy-breach.html", "breach", mockupCountAt, []string{skipLink[lang]}},
			{breachHref("b2"), "admin-privacy-breach-closed.html", "breach", mockupCountAt, []string{skipLink[lang]}},
			{pathBreachNew, "admin-privacy-breach-new.html", "breach", mockupNewAt, []string{skipLink[lang]}},
			{pathCompliance, "admin-privacy-compliance.html", "compliance", mockupToday, fix[lang]},
		}
		for _, pg := range pages {
			e.now = pg.now
			r := e.get(pg.path)
			if r.Code != http.StatusOK {
				t.Fatalf("%s %s: %d", lang, pg.path, r.Code)
			}
			webtest.CheckNoInline(t, lang+"/"+pg.tmpl, r.body)
			sameText(t, lang+"/"+pg.mockup, pageText(r.body, false), mockupText(t, lang, pg.mockup), nil, pg.onlyPage)
		}
	}
}

// TestBreaches_List: the empty journal, the countdown in its last hour and
// one that has ended.
func TestBreaches_List(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	r := e.get(pathBreaches)
	if r.Code != http.StatusOK {
		t.Fatalf("empty: %d", r.Code)
	}
	e.has(r, "breach.none", "breach.record")
	e.core.set(func(f *fakeCore) {
		f.privacy.breaches.items = []core.Breach{
			{ID: "b1", BreachFacts: core.BreachFacts{What: "First line\nSecond line", Found: testNow.Add(-71*time.Hour - 30*time.Minute)}},
			{ID: "b2", BreachFacts: core.BreachFacts{What: strings.Repeat("Long ", 40), Found: testNow.Add(-80 * time.Hour)}},
		}
	})
	e.now = testNow
	r = e.get(pathBreaches)
	e.has(r, "breach.state.last_hour", "breach.state.ended")
	if !strings.Contains(r.body, ">First line<") || !strings.Contains(r.body, "…") {
		t.Errorf("titles: %s", r.body)
	}
	r = e.get(breachHref("b2"))
	e.has(r, "breach.countdown.ended_title", "breach.close.title")
	if !strings.Contains(r.body, "box-bad") {
		t.Error("the ended countdown is not marked")
	}
	e.has(e.get(breachHref("b1")), "breach.countdown.last_hour")
	for _, bad := range []string{"", "a/b", "nope"} {
		if r := e.get(pathBreach + "?id=" + url.QueryEscape(bad)); r.Code != http.StatusNotFound {
			t.Errorf("id %q: %d", bad, r.Code)
		}
	}
}

// breachValues is a filled form of a breach.
func breachValues() url.Values {
	return url.Values{"what": {"  A laptop was lost\r\nIt held a list.  "}, "found": {"2026-12-10T09:15"}, "data": {"Names"},
		"whose": {"Sales"}, "people": {"12"}, "effects": {"Calls"}, "measures": {"Blocked"},
		"authority": {core.NotifyUndecided}, "subjects": {core.NotifyNot}, "why": {""}}
}

// TestBreaches_Record: a new breach is recorded only with its facts
// right; every refused field says what to fix and keeps the values.
func TestBreaches_Record(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.now = testNow
	r := e.get(pathBreachNew)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `value="`+testNow.Local().Format(foundLayout)+`"`) {
		t.Fatalf("form: %d", r.Code)
	}
	cases := []struct {
		name, field, value, key string
	}{
		{"no what", "what", " ", "breach.error.what"},
		{"long what", "what", strings.Repeat("a", core.BreachTextMaxLen+1), "breach.error.text"},
		{"no time", "found", "", "breach.error.found"},
		{"a later time", "found", testNow.Add(2 * time.Hour).Local().Format(foundLayout), "breach.error.found"},
		{"a date only", "found", "2026-12-10", "breach.error.found"},
		{"no people", "people", "", "breach.error.people"},
		{"negative people", "people", "-1", "breach.error.people"},
		{"too many people", "people", "100000001", "breach.error.people"},
		{"two lines", "data", "a\nb", "breach.error.line"},
		{"long line", "whose", strings.Repeat("a", core.BreachLineMaxLen+1), "breach.error.line"},
		{"control character", "measures", "a\x00b", "breach.error.text"},
	}
	for _, tc := range cases {
		form := breachValues()
		form.Set(tc.field, tc.value)
		r := e.act(pathBreachNew, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `class="field-error" id="`+tc.field+`-error"`) {
			t.Errorf("%s: %d", tc.name, r.Code)
			continue
		}
		if !strings.Contains(r.body, `value="Sales"`) && tc.field != "whose" {
			t.Errorf("%s: the values are lost", tc.name)
		}
	}
	for _, d := range []string{"", "maybe"} {
		form := breachValues()
		form.Set("authority", d)
		if r := e.act(pathBreachNew, form); r.Code != http.StatusBadRequest {
			t.Errorf("decision %q: %d", d, r.Code)
		}
	}
	if n := e.core.called("breach-create"); n != 0 {
		t.Fatalf("refused forms reached the core %d times", n)
	}
	r = e.act(pathBreachNew, breachValues())
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != breachHref("0000000000000001")+"&notice=breach-recorded" {
		t.Fatalf("record: %d %q", r.Code, r.Header().Get("Location"))
	}
	got := e.core.breachState().items
	want := time.Date(2026, 12, 10, 9, 15, 0, 0, time.Local)
	if len(got) != 1 || got[0].What != "A laptop was lost\nIt held a list." || !got[0].Found.Equal(want) || got[0].People != 12 ||
		got[0].Subjects != core.NotifyNot {
		t.Fatalf("recorded: %+v", got)
	}
	r = e.get(breachHref("0000000000000001") + "&notice=breach-recorded")
	e.has(r, "done.breach_recorded")
	if !strings.Contains(r.body, "<h1>A laptop was lost</h1>") {
		t.Errorf("heading: %s", r.body)
	}
}

// TestBreaches_SaveAndClose: a breach is changed, closed with a summary
// once, and a closed one is still corrected.
func TestBreaches_SaveAndClose(t *testing.T) {
	t.Parallel()
	e := breachEnv(t, "en")
	e.now = mockupCountAt
	form := breachValues()
	form.Set("id", "b1")
	form.Set("people", "")
	if r := e.act(pathBreachSave, form); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="people-error"`) {
		t.Fatalf("refused save: %d", r.Code)
	}
	form.Set("people", "150")
	if r := e.act(pathBreachSave, form); r.Code != http.StatusSeeOther || r.Header().Get("Location") != breachHref("b1")+"&notice=breach-saved" {
		t.Fatalf("save: %d %q", r.Code, r.Header().Get("Location"))
	}
	if got := e.core.breachState().items[0]; got.People != 150 || got.What != "A laptop was lost\nIt held a list." {
		t.Fatalf("saved: %+v", got)
	}
	for _, id := range []string{"", "a/b"} {
		f := breachValues()
		f.Set("id", id)
		if r := e.act(pathBreachSave, f); r.Code != http.StatusBadRequest {
			t.Errorf("save id %q: %d", id, r.Code)
		}
		if r := e.act(pathBreachClose, url.Values{"id": {id}, "summary": {"Done"}}); r.Code != http.StatusBadRequest {
			t.Errorf("close id %q: %d", id, r.Code)
		}
	}
	for _, s := range []string{" \r\n ", strings.Repeat("a", core.BreachTextMaxLen+1)} {
		r := e.act(pathBreachClose, url.Values{"id": {"b1"}, "summary": {s}})
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="summary-error"`) {
			t.Errorf("summary of %d characters: %d", len(s), r.Code)
		}
	}
	if n := e.core.called("breach-close"); n != 0 {
		t.Fatalf("refused closings reached the core %d times", n)
	}
	r := e.act(pathBreachClose, url.Values{"id": {"b1"}, "summary": {"The laptop was found"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != breachHref("b1")+"&notice=breach-closed" {
		t.Fatalf("close: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(breachHref("b1") + "&notice=breach-closed")
	e.has(r, "done.breach_closed")
	e.hasNot(r, "breach.close.title", "breach.countdown.text")
	if !strings.Contains(r.body, "The laptop was found") || !strings.Contains(r.body, "box-ok") {
		t.Error("the closed breach shows no summary")
	}
	r = e.act(pathBreachClose, url.Values{"id": {"b1"}, "summary": {"Again"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != breachHref("b1")+"&notice=changed" {
		t.Errorf("second close: %d %q", r.Code, r.Header().Get("Location"))
	}
	form.Set("people", "151")
	if r := e.act(pathBreachSave, form); r.Code != http.StatusSeeOther {
		t.Errorf("save of a closed breach: %d", r.Code)
	}
	if got := e.core.breachState().items[0]; got.People != 151 || got.Summary != "The laptop was found" {
		t.Errorf("corrected: %+v", got)
	}
}

// TestCompliance_Notes: every item says what is missing and links the
// place of its fix; done items have no link.
func TestCompliance_Notes(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.now = mockupToday
	marked := core.Mark{At: mockupToday, By: "a.admin"}
	e.core.set(func(f *fakeCore) {
		f.privacy.breaches.compliance = core.Compliance{Items: []core.ComplianceItem{
			{ID: core.CheckController, State: core.StateAction, Missing: []string{core.MissingController, core.MissingAddress, core.MissingContact}},
			{ID: core.CheckNotice, State: core.StateAction},
			{ID: core.CheckTerms, State: core.StateDone},
			{ID: core.CheckBreached, State: core.StateAction},
			{ID: core.CheckRegister, State: core.StateAction},
			{ID: core.CheckRequests, State: core.StateAction, Requests: []core.TermCount{
				{Term: core.TermConsider, Count: 2, Date: "2026-12-14"}, {Term: core.TermFulfil, Count: 1, Date: "2026-12-11", Late: true},
				{Term: core.TermFulfil, Count: 3, Date: "2026-12-20"}}},
			{ID: core.CheckBackup, State: core.StateDone, Marked: &marked},
			{ID: core.CheckBreaches, State: core.StateAction, Overdue: 2},
			{ID: core.CheckRecipients, State: core.StateAction, Closed: 2},
			{ID: core.CheckRead, State: core.StateAction, Published: true, Unread: 61},
			{ID: core.CheckLogs, State: core.StateAction, Reasons: []string{"short_term", "no_receiver"}},
			{ID: "unknown", State: core.StateAction},
		}}
	})
	r := e.get(pathCompliance)
	if r.Code != http.StatusOK {
		t.Fatalf("page: %d", r.Code)
	}
	for _, want := range []string{
		"Not set: the name of the controller, the registered address of the controller, the contact for personal data questions.",
		"No version is published.", "The check is off in the configuration of the server.", "The register has not been exported yet.",
		"2 requests must be considered today. 1 request was not fulfilled in time: the term ended on 11 Dec 2026. 3 requests must be fulfilled by 20 Dec 2026.",
		"Marked on 14 Dec 2026 by a.admin.", "2 open breaches whose 72-hour countdown has ended.",
		`href="/settings" aria-label="Fix: Name of the controller`, `href="/privacy/notice" aria-label="Fix:`,
		`href="/privacy/requests" aria-label="Fix:`, `href="/privacy/breaches" aria-label="Fix:`,
		"The events are kept for less than a year or not at all: set 365 days in the settings. No copy of the logs goes to another system",
		`href="/settings" aria-label="Fix: The logs are kept`,
		"2 recipients have no place and get nothing.", `href="/privacy/recipients" aria-label="Fix:`,
		"61 people have not read it yet.", `href="/privacy/notice/unread" aria-label="Fix:`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Count(r.body, `aria-label="Fix:`) != 7 || strings.Contains(r.body, `action="/privacy/compliance/backup"`) || strings.Contains(r.body, ">12. ") {
		t.Errorf("links, mark or unknown item: %s", r.body)
	}
}

// TestCompliance_RegisterAndBackup: the register is exported in the
// language of the page only with a 2FA code; the backup is marked.
func TestCompliance_RegisterAndBackup(t *testing.T) {
	t.Parallel()
	e := breachEnv(t, "uk")
	for _, code := range []string{"", "12ab56"} {
		r := e.act(pathRegisterFile, url.Values{"code": {code}})
		if r.Code != http.StatusForbidden || !strings.Contains(r.body, e.text("dir.code.refused")) || !strings.Contains(r.body, `id="rg-h"`) {
			t.Errorf("code %q: %d", code, r.Code)
		}
	}
	if n := e.core.called("register"); n != 0 {
		t.Fatalf("a refused code reached the core %d times", n)
	}
	if r := e.act(pathRegisterFile, url.Values{"code": {"000000"}}); r.Code != http.StatusForbidden || !strings.Contains(r.body, e.text("dir.code.refused")) {
		t.Errorf("a wrong code: %d", r.Code)
	}
	r := e.act(pathRegisterFile, url.Values{"code": {testCode}})
	if r.Code != http.StatusOK || r.body != "# Register\n" || r.Header().Get("Content-Type") != "text/markdown; charset=utf-8" ||
		r.Header().Get("Content-Disposition") != `attachment; filename="register-uk.md"` || r.Header().Get("Cache-Control") != "no-store" ||
		r.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(r.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("export: %d %v %q", r.Code, r.Header(), r.body)
	}
	if got := e.core.breachState().exports; !slices.Equal(got, []string{"uk"}) {
		t.Errorf("exports: %v", got)
	}
	r = e.act(pathBackupMark, nil)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathCompliance+"?notice=backup-marked" || e.core.breachState().marks != 1 {
		t.Fatalf("mark: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(pathCompliance + "?notice=backup-marked")
	e.has(r, "done.backup_marked")
	if strings.Contains(r.body, `action="/privacy/compliance/backup"`) {
		t.Error("the mark is offered again")
	}
}

// TestBreaches_Access is scenario 150 for the new pages: only an
// administrator of a core with the section opens them; a form without
// the token of the session never reaches the core.
func TestBreaches_Access(t *testing.T) {
	t.Parallel()
	pages := []string{pathBreaches, pathBreachNew, breachHref("b1"), pathCompliance}
	forms := []struct {
		path string
		form url.Values
		call string
	}{
		{pathBreachNew, breachValues(), "breach-create"},
		{pathBreachSave, func() url.Values { f := breachValues(); f.Set("id", "b1"); return f }(), "breach-update"},
		{pathBreachClose, url.Values{"id": {"b1"}, "summary": {"Done"}}, "breach-close"},
		{pathRegisterFile, url.Values{"code": {testCode}}, "register"},
		{pathBackupMark, url.Values{}, "backup"},
	}
	{ // without the section
		e := newEnv(t)
		e.signIn()
		for _, p := range pages {
			if r := e.get(p); r.Code != http.StatusNotFound {
				t.Errorf("%s: GET %s: %d", e.core.role, p, r.Code)
			}
		}
		for _, f := range forms {
			if r := e.act(f.path, clone(f.form)); r.Code != http.StatusNotFound || e.core.called(f.call) != 0 {
				t.Errorf("%s: POST %s: %d", e.core.role, f.path, r.Code)
			}
		}
	}
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := newEnv(t).withPrivacy()
		e.core.set(func(f *fakeCore) {
			f.privacy.breaches = fakeBreaches{items: sampleBreaches("en"), compliance: sampleCompliance()}
		})
		e.core.role = role
		e.signIn()
		for _, p := range pages {
			if r := e.get(p); r.Code != http.StatusForbidden {
				t.Errorf("%s: GET %s: %d", role, p, r.Code)
			}
		}
		for _, f := range forms {
			if r := e.act(f.path, clone(f.form)); r.Code != http.StatusForbidden || e.core.called(f.call) != 0 {
				t.Errorf("%s: POST %s: %d", role, f.path, r.Code)
			}
		}
	}
	{ // a form without the token of the session
		e := breachEnv(t, "en")
		for _, f := range forms {
			form := clone(f.form)
			form.Set("csrf", "wrong")
			if r := e.act(f.path, form); r.Code == http.StatusSeeOther || r.Code == http.StatusOK || e.core.called(f.call) != 0 {
				t.Errorf("%s: POST %s: %d", e.core.role, f.path, r.Code)
			}
		}
	}
}

func TestBreachTitle(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"One. Two.":         "One",
		"Line\nnext":        "Line",
		"No stop":           "No stop",
		"Ends with a stop.": "Ends with a stop",
		"v1.2 was leaked":   "v1.2 was leaked",
		"  ":                "",
	} {
		if got := breachTitle(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
