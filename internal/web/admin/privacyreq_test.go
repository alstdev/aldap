package admin

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// requestsDiff lists the sections of personal data the mockups draw that
// later stages add.
var requestsDiff = map[string][]string{
	"en": {"Planned deletion", "Data breaches", "Compliance"},
	"uk": {"Заплановане видалення", "Інциденти з даними", "Відповідність"},
}

// skipLink is the link to the content every page has and no mockup
// draws.
var skipLink = map[string]string{"en": "Skip to content", "uk": "Перейти до вмісту"}

// TestRequests_MatchesMockup compares the list of requests, the page of a
// request and the form of a written request with their mockups in both
// languages (SPEC §27.4).
func TestRequests_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := privacyEnv(t, lang)
		e.now = mockupToday
		r := e.get(pathRequests)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: list %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/requests", r.body)
		sameText(t, lang+"/admin-privacy-requests.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-requests.html"),
			requestsDiff[lang], []string{skipLink[lang]})

		// The mockup shows the answer being written.
		answer := map[string]string{"en": "The position was corrected.", "uk": "Посаду виправлено."}[lang]
		if lang == "en" {
			e.core.set(func(f *fakeCore) {
				f.privacy.requests[2].Comment = "The position is wrong: it must be «Chief accountant»."
			})
		}
		r = e.get(requestHref("r3"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: request %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/request", r.body)
		sameText(t, lang+"/admin-privacy-request.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-request.html"),
			[]string{answer}, []string{skipLink[lang]})

		if lang == "en" {
			e.core.set(func(f *fakeCore) { f.privacy.requests[0].Note = "Letter by post, incoming No. 245" })
		}
		r = e.get(requestHref("r1"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: copy %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/request_copy", r.body)
		sameText(t, lang+"/admin-privacy-request-copy.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-request-copy.html"),
			nil, []string{skipLink[lang]})
		e.core.set(func(f *fakeCore) {
			until := mockupToday.AddDate(0, 0, 7)
			q := &f.privacy.requests[0]
			q.Closed, q.Outcome, q.Copy, q.CopyUntil, q.CopyLang = &mockupToday, core.OutcomeDone, core.CopyReady, &until, "uk"
		})
		r = e.get(requestHref("r1"))
		sameText(t, lang+"/admin-privacy-request-copy-ready.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-request-copy-ready.html"),
			nil, []string{skipLink[lang]})

		r = e.get(pathRequestNew)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: letter %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/request_letter", r.body)
		sameText(t, lang+"/admin-privacy-request-letter.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-request-letter.html"),
			nil, []string{skipLink[lang]})
	}
}

// reLogSection is the section of the log on a card.
var reLogSection = regexp.MustCompile(`(?s)<section class="section" aria-labelledby="log-h">.*?</section>`)

// reMockupLog is the section of the log in its mockup.
var reMockupLog = regexp.MustCompile(`(?s)<section aria-labelledby="lg-h".*?</section>`)

// TestUserLog_MatchesMockup compares the section of the log of the card
// with its mockup in both languages (SPEC §27.6).
func TestUserLog_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := privacyEnv(t, lang)
		e.now = mockupToday
		r := e.get(dirUserHref(idKoval))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: card %d", lang, r.Code)
		}
		section := reLogSection.FindString(r.body)
		if section == "" {
			t.Fatalf("%s: the card has no log", lang)
		}
		raw, err := os.ReadFile("../../../docs/ui/mockups/" + lang + "/admin-user-log.html")
		if err != nil {
			t.Fatal(err)
		}
		mock := webtest.VisibleText(reMockupLog.FindString(string(raw)))
		if len(mock) == 0 {
			t.Fatalf("%s: the mockup has no log", lang)
		}
		sameText(t, lang+"/admin-user-log.html", webtest.VisibleText(section), mock, nil, nil)
	}
}

// TestUserLog_Pages: the card pages the log five entries at a time; a
// wrong page is not found; only an administrator sees the log; a locked
// storage is said.
func TestUserLog_Pages(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.core.set(func(f *fakeCore) {
		all := make([]core.LogEntry, 0, 3*len(sampleLog()))
		for range 3 {
			all = append(all, sampleLog()...)
		}
		f.privacy.log["o.koval"] = all[:12]
		f.privacy.logTotal = 0
	})
	card := dirUserHref(idKoval)
	r := e.get(card)
	if !strings.Contains(r.body, "1–5 of 12") || !strings.Contains(r.body, `href="`+strings.ReplaceAll(card, "&", "&amp;")+`&amp;log=2#log-h"`) {
		t.Fatalf("page 1: %s", reLogSection.FindString(r.body))
	}
	r = e.get(card + "&log=3")
	if !strings.Contains(r.body, "11–12 of 12") || strings.Contains(r.body, "log=4") || e.core.called("log o.koval 3") != 1 {
		t.Fatalf("page 3: %s", reLogSection.FindString(r.body))
	}
	for _, bad := range []string{"0", "-1", "x", "99999999"} {
		if r := e.get(card + "&log=" + url.QueryEscape(bad)); r.Code != http.StatusNotFound {
			t.Errorf("log=%s: %d", bad, r.Code)
		}
	}
	e.core.failWith("log", coreError(http.StatusServiceUnavailable, "store_locked"))
	e.has(e.get(card), "log.locked")
	e.core.failWith("log", coreError(http.StatusConflict, "no_store"))
	if r := e.get(card); r.Code != http.StatusOK || strings.Contains(r.body, `aria-labelledby="log-h"`) {
		t.Errorf("without a storage: %d", r.Code)
	}
	e.core.failWith("log", nil)

	op := privacyEnv(t, "en")
	op.core.role = core.RoleOperator
	op.signIn()
	if r := op.get(card); r.Code != http.StatusOK || strings.Contains(r.body, `aria-labelledby="log-h"`) || op.core.called("log ") != 0 {
		t.Errorf("an operator sees the log: %d", r.Code)
	}
}

// TestRequests_Close: a request from the user page needs an answer; the
// decision is shown on the page; a closed request is not closed again; a
// copy is only refused here.
func TestRequests_Close(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.now = mockupToday
	r := e.act(pathRequestClose, url.Values{"id": {"r3"}, "outcome": {core.OutcomeDone}})
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("without an answer: %d", r.Code)
	}
	e.has(r, "request.answer.required")
	r = e.act(pathRequestClose, url.Values{"id": {"r3"}, "outcome": {core.OutcomeDone}, "answer": {strings.Repeat("a", core.RequestAnswerMaxLen+1)}})
	if r.Code != http.StatusUnprocessableEntity || e.core.called("request-close") != 1 {
		t.Fatalf("a long answer: %d, %d calls", r.Code, e.core.called("request-close"))
	}
	r = e.act(pathRequestClose, url.Values{"id": {"r3"}, "outcome": {core.OutcomeDone}, "answer": {"The position\r\nwas corrected."}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != requestHref("r3")+"&notice=request-closed" {
		t.Fatalf("close: %d %q", r.Code, r.Header().Get("Location"))
	}
	page := e.get(requestHref("r3") + "&notice=request-closed")
	e.has(page, "done.request_closed", "request.outcome.done")
	if !strings.Contains(page.body, "The position\nwas corrected.") || strings.Contains(page.body, `name="answer"`) {
		t.Errorf("closed request: %s", page.body)
	}
	if r := e.act(pathRequestClose, url.Values{"id": {"r3"}, "outcome": {core.OutcomeRefused}, "answer": {"No."}}); r.Header().Get("Location") != requestHref("r3")+"&notice=changed" {
		t.Errorf("close again: %d %q", r.Code, r.Header().Get("Location"))
	}

	// A copy: no answer field; the copy or the refusal.
	page = e.get(requestHref("r1"))
	e.has(page, "request.copy.refuse", "request.copy.form")
	if strings.Contains(page.body, `name="answer"`) || strings.Contains(page.body, `value="done"`) {
		t.Errorf("copy page offers an answer or «Done»")
	}
	if r := e.act(pathRequestClose, url.Values{"id": {"r1"}, "outcome": {core.OutcomeRefused}}); r.Code != http.StatusSeeOther {
		t.Fatalf("refuse a copy: %d", r.Code)
	}
	e.has(e.get(requestHref("r1")), "request.copy.refused_answer")

	for _, bad := range []url.Values{{"id": {"r2"}, "outcome": {"maybe"}}, {"outcome": {core.OutcomeDone}}, {"id": {"a/b"}, "outcome": {core.OutcomeDone}}} {
		if r := e.act(pathRequestClose, bad); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	list := e.get(pathRequests + "?state=closed")
	if !strings.Contains(list.body, "Olena Koval") || !strings.Contains(list.body, "Taras Melnyk") || strings.Contains(list.body, "Iryna Bondar") {
		t.Errorf("closed list: %s", list.body)
	}
	if r := e.get(pathRequests + "?state=all"); r.Code != http.StatusNotFound {
		t.Errorf("unknown state: %d", r.Code)
	}
	if r := e.get(requestHref("nothing")); r.Code != http.StatusNotFound {
		t.Errorf("unknown request: %d", r.Code)
	}
}

// TestRequests_Letter: a written request needs a person, how it came and
// a day not later than today; a second open request of a type is
// refused.
// TestRequests_Copy is scenario 141 in the console: the copy is formed
// with a 2FA code in the chosen language; the copy of a written request
// is downloaded on the page, each time with a code, as a file that cannot
// run; the copy of a request from the user page is the person's to
// download.
func TestRequests_Copy(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.now = mockupToday
	for _, bad := range []url.Values{{"id": {"r1"}, "lang": {"de"}, "code": {testCode}}, {"lang": {"uk"}, "code": {testCode}}, {"id": {"a/b"}, "lang": {"uk"}}} {
		if r := e.act(pathCopyForm, bad); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	r := e.act(pathCopyForm, url.Values{"id": {"r1"}, "lang": {"uk"}})
	if r.Code != http.StatusForbidden || e.core.called("copy-form") != 0 {
		t.Fatalf("without a code: %d, %d calls", r.Code, e.core.called("copy-form"))
	}
	e.has(r, "dir.code.refused")
	r = e.act(pathCopyForm, url.Values{"id": {"r1"}, "lang": {"uk"}, "code": {"000000"}})
	if r.Code != http.StatusForbidden || !strings.Contains(r.body, `<option value="uk" selected>`) {
		t.Fatalf("a wrong code: %d", r.Code)
	}
	e.has(r, "dir.code.refused")
	r = e.act(pathCopyForm, url.Values{"id": {"r1"}, "lang": {"uk"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != requestHref("r1")+"&notice=copy-formed" || e.core.called("copy-form r1 uk") != 2 {
		t.Fatalf("form: %d %q", r.Code, r.Header().Get("Location"))
	}
	page := e.get(requestHref("r1") + "&notice=copy-formed")
	e.has(page, "done.copy_formed", "request.outcome.done", "request.copy.download_hint", "request.copy.download")
	if until := e.text("request.copy.ready_letter", "date", "17 Dec 2026"); !strings.Contains(page.body, until) {
		t.Errorf("the page lacks %q", until)
	}
	if r := e.act(pathCopyForm, url.Values{"id": {"r1"}, "lang": {"uk"}, "code": {testCode}}); r.Header().Get("Location") != requestHref("r1")+"&notice=changed" {
		t.Errorf("form again: %d %q", r.Code, r.Header().Get("Location"))
	}

	for _, code := range []string{"", "000000"} {
		if r := e.act(pathCopyFile, url.Values{"id": {"r1"}, "code": {code}}); r.Code != http.StatusForbidden || r.Header().Get("Content-Disposition") != "" {
			t.Errorf("file with code %q: %d", code, r.Code)
		}
	}
	for range 2 {
		r := e.act(pathCopyFile, url.Values{"id": {"r1"}, "code": {testCode}})
		h := r.Header()
		if r.Code != http.StatusOK || r.body != fakeCopy || h.Get("Content-Disposition") != `attachment; filename="copy-of-data.html"` ||
			!strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
			t.Fatalf("file: %d %v", r.Code, h)
		}
	}

	// The copy of a request from the user page waits for the person.
	e.core.set(func(f *fakeCore) {
		q := f.privacy.requests[0]
		q.ID, q.Source, q.Note, q.Closed, q.Copy, q.CopyUntil = "r4", core.SourcePage, "", nil, "", nil
		f.privacy.requests = append(f.privacy.requests, q)
	})
	page = e.get(requestHref("r4"))
	if hint := e.h.Renderer().Bundle().Catalog("en").N("request.copy.hint_page", 7); !strings.Contains(page.body, hint) {
		t.Errorf("the page lacks %q", hint)
	}
	if r := e.act(pathCopyForm, url.Values{"id": {"r4"}, "lang": {"en"}, "code": {testCode}}); r.Code != http.StatusSeeOther {
		t.Fatalf("form r4: %d", r.Code)
	}
	page = e.get(requestHref("r4"))
	e.hasNot(page, "request.copy.download")
	if ready := e.text("request.copy.ready_page", "date", "17 Dec 2026"); !strings.Contains(page.body, ready) {
		t.Errorf("the page lacks %q", ready)
	}
	if r := e.act(pathCopyFile, url.Values{"id": {"r4"}, "code": {testCode}}); r.Header().Get("Location") != requestHref("r4")+"&notice=changed" {
		t.Errorf("file of a page copy: %d %q", r.Code, r.Header().Get("Location"))
	}
	for state, key := range map[string]string{core.CopyDownloaded: "request.copy.downloaded", core.CopyExpired: "request.copy.expired"} {
		e.core.set(func(f *fakeCore) { f.privacy.requests[3].Copy = state })
		e.has(e.get(requestHref("r4")), key)
	}
}

func TestRequests_Letter(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	form := func(change func(url.Values)) url.Values {
		v := url.Values{"account": {"m.bondar"}, "type": {core.RequestErase}, "note": {"Letter by post, No. 12"}, "received": {"2026-12-09"}}
		change(v)
		return v
	}
	for _, c := range []struct {
		name   string
		change func(url.Values)
		status int
		key    string
	}{
		{"no user", func(v url.Values) { v.Set("account", " ") }, http.StatusUnprocessableEntity, "request.letter.account_error"},
		{"no note", func(v url.Values) { v.Set("note", "") }, http.StatusUnprocessableEntity, "request.letter.note_error"},
		{"a note of two lines", func(v url.Values) { v.Set("note", "a\nb") }, http.StatusUnprocessableEntity, "request.letter.note_error"},
		{"a future day", func(v url.Values) { v.Set("received", "2026-12-11") }, http.StatusUnprocessableEntity, "request.letter.received_error"},
		{"no day", func(v url.Values) { v.Set("received", "") }, http.StatusUnprocessableEntity, "request.letter.received_error"},
		{"a long comment", func(v url.Values) { v.Set("comment", strings.Repeat("a", core.RequestCommentMaxLen+1)) }, http.StatusUnprocessableEntity, "request.letter.comment_error"},
		{"an unknown user", func(v url.Values) { v.Set("account", "nobody") }, http.StatusUnprocessableEntity, "request.letter.account_unknown"},
		{"an open request", func(v url.Values) { v.Set("account", "o.koval"); v.Set("type", core.RequestRectify) }, http.StatusConflict, "request.letter.type_open"},
	} {
		r := e.act(pathRequestNew, form(c.change))
		if r.Code != c.status {
			t.Errorf("%s: %d", c.name, r.Code)
			continue
		}
		if c.key == "request.letter.note_error" || c.key == "request.letter.comment_error" {
			n := map[string]string{"request.letter.note_error": "256", "request.letter.comment_error": "1000"}[c.key]
			if !strings.Contains(r.body, e.text(c.key, "n", n)) {
				t.Errorf("%s: no message", c.name)
			}
			continue
		}
		e.has(r, c.key)
	}
	if r := e.act(pathRequestNew, form(func(v url.Values) { v.Set("type", "all") })); r.Code != http.StatusBadRequest {
		t.Errorf("unknown type: %d", r.Code)
	}
	r := e.act(pathRequestNew, form(func(url.Values) {}))
	if r.Code != http.StatusSeeOther || !strings.HasSuffix(r.Header().Get("Location"), "&notice=request-registered") ||
		e.core.called("request-register m.bondar erase 2026-12-09") != 1 {
		t.Fatalf("register: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestRequests_Access: the pages answer 404 without the section and 403
// below an administrator, and the forms do not reach the core then.
func TestRequests_Access(t *testing.T) {
	t.Parallel()
	pages := []string{pathRequests, requestHref("r1"), pathRequestNew}
	forms := []struct {
		path string
		form url.Values
		call string
	}{
		{pathRequestClose, url.Values{"id": {"r3"}, "outcome": {core.OutcomeRefused}, "answer": {"No."}}, "request-close"},
		{pathRequestNew, url.Values{"account": {"m.bondar"}, "type": {core.RequestCopy}, "note": {"Letter"}, "received": {"2026-12-09"}}, "request-register"},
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
}
