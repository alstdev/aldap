package portal

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// testContact is the contact for questions about personal data.
const testContact = "privacy@example.org"

// day is noon of a day of the mockups.
func day(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.Local) }

// answerText and commentText are the answer and the comment the mockup
// of an answer shows.
var (
	answerText = map[string]string{
		"en": "Your colleagues need the mobile phone to reach you during on-call duty. We will delete it when your access is closed.",
		"uk": "Мобільний телефон потрібен колегам, щоб звʼязатися з вами під час чергувань. Ми видалимо його, коли ваш доступ буде закрито.",
	}
	commentText = map[string]string{
		"en": "Please delete my mobile phone: I no longer use it.",
		"uk": "Прошу видалити мій мобільний телефон: я ним більше не користуюсь.",
	}
)

// samplePrivacy is the personal data section of the mockups in lang: an
// answered request not yet opened, a request waiting for an answer and
// one change of the data.
func samplePrivacy(lang string) *core.PortalPrivacy {
	closed := day(2026, 12, 9)
	return &core.PortalPrivacy{
		Requests: []core.PortalRequest{
			{ID: "r1", Type: core.RequestErase, Source: core.SourcePage, Comment: commentText[lang], Created: day(2026, 12, 2),
				Due: "2027-01-01", Closed: &closed, Outcome: core.OutcomeRefused, Answer: answerText[lang], Contact: testContact},
			{ID: "r2", Type: core.RequestRectify, Source: core.SourcePage, Comment: "-", Created: day(2026, 12, 12), Due: "2027-01-11"},
		},
		Answered:   true,
		Changes:    []core.DataChange{{At: day(2026, 12, 10), Kind: core.LogChange}},
		ChangeDays: 7,
	}
}

// addRequest adds a request to the section of the fake.
func (e *env) addRequest(q core.PortalRequest) {
	e.core.set(func(f *fakeCore) {
		if f.privacy == nil {
			f.privacy = &core.PortalPrivacy{ChangeDays: 7}
		}
		f.privacy.Requests = append(f.privacy.Requests, q)
	})
}

func (f *fakeCore) PortalRequest(_ context.Context, who core.Caller, id string) (core.PortalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "request "+id); err != nil {
		return core.PortalRequest{}, err
	}
	if err := f.held(who); err != nil {
		return core.PortalRequest{}, err
	}
	if f.privacy != nil {
		for i := range f.privacy.Requests {
			q := &f.privacy.Requests[i]
			if q.ID != id {
				continue
			}
			if !q.Open() {
				q.Seen = true
			}
			return *q, nil
		}
	}
	return core.PortalRequest{}, coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) PortalRequestCreate(_ context.Context, who core.Caller, typ, comment, lang string) (core.PortalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "request_create "+typ+" "+lang); err != nil {
		return core.PortalRequest{}, err
	}
	if err := f.held(who); err != nil {
		return core.PortalRequest{}, err
	}
	if f.privacy == nil {
		return core.PortalRequest{}, coreError(http.StatusNotFound, "not_found")
	}
	for _, q := range f.privacy.Requests {
		if q.Type == typ && q.Open() {
			return core.PortalRequest{}, coreError(http.StatusConflict, "request_open")
		}
	}
	if comment == "" && typ != core.RequestCopy {
		return core.PortalRequest{}, coreError(http.StatusBadRequest, "invalid")
	}
	q := core.PortalRequest{ID: "r-new", Type: typ, Source: core.SourcePage, Comment: comment, Created: day(2026, 12, 14), Due: "2027-01-13"}
	f.privacy.Requests = append(f.privacy.Requests, q)
	return q, nil
}

// fakeCopy is the copy of data the fake hands over.
const fakeCopy = "<!doctype html><title>Copy of data</title>"

func (f *fakeCore) PortalCopy(_ context.Context, who core.Caller, id, password, code string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "copy "+id); err != nil {
		return nil, err
	}
	if err := f.signedInStep(who); err != nil {
		return nil, err
	}
	var q *core.PortalRequest
	if f.privacy != nil {
		for i := range f.privacy.Requests {
			if f.privacy.Requests[i].ID == id && f.privacy.Requests[i].Copy == core.CopyReady {
				q = &f.privacy.Requests[i]
			}
		}
	}
	if q == nil {
		return nil, coreError(http.StatusNotFound, "no_copy")
	}
	// One answer for a wrong password and a wrong code, as the core gives.
	if password != f.password || (f.account.TOTP && code != testCode) {
		return nil, coreError(http.StatusForbidden, "invalid_credentials")
	}
	q.Copy = core.CopyDownloaded
	return []byte(fakeCopy), nil
}

// Differences between the pages of the requests and their mockups.
var (
	// The mockup shows a name from the directory, which the copy of the
	// directory of the tests does not hold.
	privacyMockup = texts{"en": {"Olena Koval · o.koval"}, "uk": {"Olena Koval · o.koval"}}
	privacyPage   = texts{"en": {"j.smith"}, "uk": {"j.smith"}}
)

// TestRequests_MatchMockups compares the pages of the data requests with
// their mockups (SPEC §27.4, §27.11).
func TestRequests_MatchMockups(t *testing.T) {
	t.Parallel()
	copyClosed := day(2026, 12, 16)
	cases := []struct {
		mockup               string
		open                 func(e *env, lang string) resp
		onlyMockup, onlyPage texts
	}{
		{mockup: "portal-account-privacy.html", open: func(e *env, lang string) resp {
			e.core.privacy = samplePrivacy(lang)
			e.signIn()
			return e.get(pathHome)
		}, onlyMockup: privacyMockup, onlyPage: privacyPage},
		{mockup: "portal-request-new.html", open: func(e *env, lang string) resp {
			e.core.privacy = samplePrivacy(lang)
			e.signIn()
			return e.get(pathRequestNew)
		}},
		{mockup: "portal-request.html", open: func(e *env, _ string) resp {
			e.core.privacy = &core.PortalPrivacy{ChangeDays: 7}
			e.signIn()
			r := e.act(pathRequestNew, url.Values{"type": {core.RequestCopy}})
			if r.Code != http.StatusSeeOther {
				e.t.Fatalf("send: %d", r.Code)
			}
			return e.get(r.Header().Get("Location"))
		}},
		{mockup: "portal-request-answer.html", open: func(e *env, lang string) resp {
			e.core.privacy = samplePrivacy(lang)
			e.signIn()
			return e.get(requestHref("r1"))
		}},
		{mockup: "portal-copy-download.html", open: func(e *env, _ string) resp {
			ready, until := day(2026, 12, 16), day(2026, 12, 23)
			e.core.privacy = &core.PortalPrivacy{ChangeDays: 7, Requests: []core.PortalRequest{{ID: "c1", Type: core.RequestCopy,
				Source: core.SourcePage, Created: day(2026, 12, 14), Due: "2026-12-29", Closed: &ready,
				Outcome: core.OutcomeDone, Copy: core.CopyReady, CopyUntil: &until}}}
			e.signIn()
			return e.get(requestHref("c1"))
		}},
		{mockup: "portal-request-copy-refused.html", open: func(e *env, _ string) resp {
			e.core.privacy = &core.PortalPrivacy{ChangeDays: 7, Requests: []core.PortalRequest{{ID: "c1", Type: core.RequestCopy,
				Source: core.SourcePage, Created: day(2026, 12, 14), Due: "2026-12-29", Closed: &copyClosed,
				Outcome: core.OutcomeRefused, Contact: testContact}}}
			e.signIn()
			return e.get(requestHref("c1"))
		}},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.core.account.TOTP = true
			// The person read the notice in force: the footer links it.
			e.core.notice = loadNotice(t, lang)
			e.core.read = e.core.notice.Version
			r := tc.open(e, lang)
			name := lang + "/" + tc.mockup
			if r.Code != http.StatusOK {
				t.Fatalf("%s: status %d", name, r.Code)
			}
			webtest.CheckNoInline(t, name, r.body)
			sameText(t, name, pageText(r.body, false), mockupText(t, lang, tc.mockup), tc.onlyMockup[lang], tc.onlyPage[lang])
		}
	}
}

// TestRequests_Account checks the parts of the account page: the banner
// stays until the answer is opened, a type waiting for an answer cannot
// be sent again, and without the personal data log nothing is shown.
func TestRequests_Account(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.privacy = samplePrivacy("en")
	e.signIn()
	r := e.get(pathHome)
	if !strings.Contains(r.body, "There is an answer to your request") || !strings.Contains(r.body, `href="/request?id=r1"`) {
		t.Fatalf("no banner:\n%s", r.body)
	}
	if r := e.get(requestHref("r1")); r.Code != http.StatusOK {
		t.Fatalf("answer: %d", r.Code)
	}
	r = e.get(pathHome)
	if strings.Contains(r.body, "There is an answer to your request") {
		t.Error("the banner stays after the answer was opened")
	}
	if !strings.Contains(r.body, "Answered on 9 Dec 2026") {
		t.Errorf("no date of the answer:\n%s", r.body)
	}

	// Every type waits for an answer: no button.
	e.core.set(func(f *fakeCore) {
		f.privacy.Requests = nil
		for _, typ := range core.RequestTypes {
			f.privacy.Requests = append(f.privacy.Requests, core.PortalRequest{ID: "o-" + typ, Type: typ, Created: day(2026, 12, 3), Due: "2027-01-02"})
		}
	})
	if r := e.get(pathHome); strings.Contains(r.body, `href="/requests/new"`) {
		t.Error("the button to send a request is shown with every type waiting")
	}

	// No change: the text says so.
	e.core.set(func(f *fakeCore) { f.privacy.Changes = nil })
	if r := e.get(pathHome); !strings.Contains(r.body, "There were no changes in the last 7 days.") || strings.Contains(r.body, "In the last 7 days.") {
		t.Errorf("no empty changes:\n%s", r.body)
	}

	// Without the section the pages of the requests do not exist.
	e.core.set(func(f *fakeCore) { f.privacy = nil })
	r = e.get(pathHome)
	if strings.Contains(r.body, "Data requests") || strings.Contains(r.body, "Changes of your data") {
		t.Error("the sections are shown without the personal data log")
	}
	if r := e.get(pathRequestNew); r.Code != http.StatusNotFound {
		t.Errorf("form without the section: %d", r.Code)
	}
}

// TestRequests_Send checks the form of a new request.
func TestRequests_Send(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", core.RequestCommentMaxLen+1)
	cases := []struct {
		name    string
		form    url.Values
		status  int
		text    string
		checked string
	}{
		{"no comment", url.Values{"type": {core.RequestErase}}, http.StatusUnprocessableEntity,
			"Write a comment: what exactly you ask for.", core.RequestErase},
		{"blank comment", url.Values{"type": {core.RequestObject}, "comment": {" \r\n\t "}}, http.StatusUnprocessableEntity,
			"Write a comment: what exactly you ask for.", core.RequestObject},
		{"long comment", url.Values{"type": {core.RequestErase}, "comment": {long}}, http.StatusUnprocessableEntity,
			"The comment must be at most 1000 characters.", core.RequestErase},
		{"control character", url.Values{"type": {core.RequestErase}, "comment": {"a\x00b"}}, http.StatusUnprocessableEntity,
			"The comment must be at most 1000 characters.", core.RequestErase},
		{"type waiting", url.Values{"type": {core.RequestRectify}, "comment": {"My phone is wrong."}}, http.StatusConflict,
			"A request of this kind is already waiting for an answer.", core.RequestCopy},
		{"unknown type", url.Values{"type": {"payment"}, "comment": {"x"}}, http.StatusBadRequest, "", ""},
		{"no type", url.Values{"comment": {"x"}}, http.StatusBadRequest, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.core.privacy = samplePrivacy("en")
			e.signIn()
			r := e.act(pathRequestNew, tc.form)
			if r.Code != tc.status {
				t.Fatalf("status %d, want %d\n%s", r.Code, tc.status, r.body)
			}
			if tc.text != "" && !strings.Contains(r.body, tc.text) {
				t.Errorf("no %q:\n%s", tc.text, r.body)
			}
			if tc.checked != "" && !strings.Contains(r.body, `value="`+tc.checked+`" aria-describedby="type-`) {
				t.Fatalf("type %s not offered:\n%s", tc.checked, r.body)
			}
			if tc.checked != "" && !strings.Contains(r.body, `value="`+tc.checked+`" aria-describedby="type-`+typeIndex(tc.checked)+`-hint" checked`) {
				t.Errorf("type %s not kept:\n%s", tc.checked, r.body)
			}
			if n := e.core.called("request_create"); tc.status == http.StatusConflict && n != 1 || tc.status != http.StatusConflict && n != 0 {
				t.Errorf("calls of the core: %d", n)
			}
		})
	}

	t.Run("sent", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.lang = langHeader["uk"]
		e.core.privacy = samplePrivacy("uk")
		e.signIn()
		form := e.get(pathRequestNew)
		if !strings.Contains(form.body, `value="`+core.RequestRectify+`" aria-describedby="type-1-hint" disabled`) {
			t.Errorf("the waiting type is not disabled:\n%s", form.body)
		}
		r := e.act(pathRequestNew, url.Values{"type": {core.RequestObject}, "comment": {"  Проти розсилки.\r\nДякую.  "}})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/request?id=r-new&notice=sent" {
			t.Fatalf("send: %d %q", r.Code, r.Header().Get("Location"))
		}
		if name, _ := e.core.lastCall(); name != "request_create "+core.RequestObject+" uk" {
			t.Errorf("call %q", name)
		}
		e.core.mu.Lock()
		got := e.core.privacy.Requests[len(e.core.privacy.Requests)-1].Comment
		e.core.mu.Unlock()
		if got != "Проти розсилки.\nДякую." {
			t.Errorf("comment %q", got)
		}
		page := e.get(r.Header().Get("Location"))
		if !strings.Contains(page.body, "Запит надіслано") {
			t.Errorf("no mark of the sent request:\n%s", page.body)
		}
		// A second open of the address does not repeat the mark of a
		// closed request.
		if again := e.get(requestHref("r1") + "&notice=sent"); strings.Contains(again.body, "Запит надіслано") {
			t.Error("the mark is shown on an answered request")
		}
	})

	t.Run("form token", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.core.privacy = samplePrivacy("en")
		e.signIn()
		r := e.act(pathRequestNew, url.Values{"type": {core.RequestCopy}, "csrf": {"forged"}})
		if r.Code != http.StatusForbidden || e.core.called("request_create") != 0 {
			t.Errorf("forged token: %d, calls %d", r.Code, e.core.called("request_create"))
		}
	})
}

// typeIndex is the place of a type on the form.
func typeIndex(typ string) string {
	for i, t := range core.RequestTypes {
		if t == typ {
			return string(rune('0' + i))
		}
	}
	return "?"
}

// TestRequests_View checks the page of a request.
func TestRequests_View(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.privacy = samplePrivacy("en")
	for _, target := range []string{pathRequest, pathRequest + "?id=", pathRequest + "?id=" + strings.Repeat("a", maxRequestID+1),
		pathRequest + "?id=a%2Fb", requestHref("r1")} {
		if r := e.get(target); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
			t.Errorf("%s without a session: %d %q", target, r.Code, r.Header().Get("Location"))
		}
	}
	e.signIn()
	for _, target := range []string{pathRequest, pathRequest + "?id=", pathRequest + "?id=" + strings.Repeat("a", maxRequestID+1),
		pathRequest + "?id=a%2Fb", requestHref("someone-else")} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
	r := e.get(requestHref("r2"))
	if r.Code != http.StatusOK || !strings.Contains(r.body, "The answer will appear here by 11 Jan 2027") || strings.Contains(r.body, testContact) {
		t.Errorf("open request:\n%s", r.body)
	}
	// An answered request of another type than a copy shows the answer,
	// the contact and the authority.
	r = e.get(requestHref("r1"))
	for _, want := range []string{answerText["en"], testContact, "personal data protection authority", "Refused"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("answer: no %q", want)
		}
	}
	// A written request answered without a text shows no empty answer.
	closed := day(2026, 12, 11)
	e.addRequest(core.PortalRequest{ID: "l1", Type: core.RequestObject, Source: core.SourceLetter, Created: day(2026, 12, 1),
		Due: "2026-12-31", Closed: &closed, Outcome: core.OutcomeDone, Contact: testContact})
	r = e.get(requestHref("l1"))
	if r.Code != http.StatusOK || strings.Contains(r.body, `id="an-h"`) || !strings.Contains(r.body, "Done") {
		t.Errorf("letter without an answer:\n%s", r.body)
	}
}

// TestRequests_Copy is scenario 141 on the user page: the copy is
// downloaded once with the current password and, with 2FA, the code; a
// wrong one reads the same; a copy that is gone says why.
func TestRequests_Copy(t *testing.T) {
	t.Parallel()
	ready, until := day(2026, 12, 16), day(2026, 12, 23)
	copyReq := core.PortalRequest{ID: "c1", Type: core.RequestCopy, Source: core.SourcePage, Created: day(2026, 12, 14), Due: "2026-12-29",
		Closed: &ready, Outcome: core.OutcomeDone, Copy: core.CopyReady, CopyUntil: &until}
	e := newEnv(t)
	e.core.privacy = &core.PortalPrivacy{ChangeDays: 7}
	e.addRequest(copyReq)
	if r := e.do(http.MethodPost, pathCopy, url.Values{"id": {"c1"}, "current": {e.core.password}}); r.Code == http.StatusOK || e.core.called("copy") != 0 {
		t.Fatalf("without a session: %d", r.Code)
	}
	e.signIn()
	page := e.get(requestHref("c1"))
	e.has(page, "portal.copy.ready", "portal.copy.download", "portal.copy.warning")
	if strings.Contains(page.body, `name="otp"`) {
		t.Error("a code field without 2FA")
	}
	for _, bad := range []string{"", strings.Repeat("a", maxRequestID+1), "a/b"} {
		if r := e.act(pathCopy, url.Values{"id": {bad}, "current": {e.core.password}}); r.Code != http.StatusNotFound {
			t.Errorf("id %q: %d", bad, r.Code)
		}
	}
	r := e.act(pathCopy, url.Values{"id": {"c1"}})
	if r.Code != http.StatusUnauthorized || e.core.called("copy") != 0 {
		t.Fatalf("without a password: %d, %d calls", r.Code, e.core.called("copy"))
	}
	e.has(r, "portal.change.failed.password")
	r = e.act(pathCopy, url.Values{"id": {"c1"}, "current": {"not-the-password"}})
	if r.Code != http.StatusUnauthorized || r.Header().Get("Content-Disposition") != "" {
		t.Fatalf("a wrong password: %d", r.Code)
	}
	e.has(r, "portal.change.failed.password", "portal.copy.download")
	r = e.act(pathCopy, url.Values{"id": {"c1"}, "current": {e.core.password}})
	h := r.Header()
	if r.Code != http.StatusOK || r.body != fakeCopy || h.Get("Content-Disposition") != `attachment; filename="copy-of-data.html"` ||
		!strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %v", r.Code, h)
	}
	if r := e.act(pathCopy, url.Values{"id": {"c1"}, "current": {e.core.password}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != requestHref("c1") {
		t.Errorf("second download: %d %q", r.Code, r.Header().Get("Location"))
	}
	page = e.get(requestHref("c1"))
	e.has(page, "portal.copy.downloaded", "request.outcome.done")
	e.hasNot(page, "portal.copy.download")

	// With 2FA a wrong code reads like a wrong password.
	totp := newEnv(t)
	totp.core.account.TOTP = true
	totp.core.privacy = &core.PortalPrivacy{ChangeDays: 7}
	totp.addRequest(copyReq)
	totp.signIn()
	if page := totp.get(requestHref("c1")); !strings.Contains(page.body, `name="otp"`) {
		t.Error("no code field with 2FA")
	}
	r = totp.act(pathCopy, url.Values{"id": {"c1"}, "current": {totp.core.password}, "otp": {"000000"}})
	if r.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", r.Code)
	}
	totp.has(r, "portal.change.failed.code")
	if r := totp.act(pathCopy, url.Values{"id": {"c1"}, "current": {totp.core.password}, "otp": {testCode}}); r.Code != http.StatusOK {
		t.Errorf("download with 2FA: %d", r.Code)
	}

	expired := newEnv(t)
	expired.core.privacy = &core.PortalPrivacy{ChangeDays: 7}
	gone := copyReq
	gone.Copy = core.CopyExpired
	expired.addRequest(gone)
	expired.signIn()
	page = expired.get(requestHref("c1"))
	expired.has(page, "portal.copy.expired")
	expired.hasNot(page, "portal.copy.download")
}

// TestRequests_DirectoryPassword: a session of the password of the
// directory has the pages of the requests and of the copy where the core
// says so, and none of them elsewhere; a directory that does not answer
// keeps the copy and is not called a wrong password.
func TestRequests_DirectoryPassword(t *testing.T) {
	t.Parallel()
	ready, until := day(2026, 12, 16), day(2026, 12, 23)
	copyReq := core.PortalRequest{ID: "c1", Type: core.RequestCopy, Source: core.SourcePage, Created: day(2026, 12, 14), Due: "2026-12-29",
		Closed: &ready, Outcome: core.OutcomeDone, Copy: core.CopyReady, CopyUntil: &until}
	open := func(privacy bool) *env {
		e := directoryEnv(t, !privacy, true)
		if privacy {
			e.core.set(func(f *fakeCore) { f.privacy = &core.PortalPrivacy{ChangeDays: 7} })
			e.addRequest(copyReq)
		}
		if r := e.post(pathSignIn, codeForm(testUser, testPassword, testCode)); r.Code != http.StatusSeeOther {
			t.Fatalf("sign-in: %d", r.Code)
		}
		return e
	}

	off := open(false)
	off.hasNot(off.get(pathHome), "portal.requests.title")
	for _, path := range []string{pathRequestNew, requestHref("c1")} {
		if r := off.get(path); r.Code != http.StatusNotFound {
			t.Errorf("without the section %s: %d", path, r.Code)
		}
	}

	e := open(true)
	e.has(e.get(pathHome), "portal.requests.title", "portal.requests.new")
	if r := e.get(pathRequestNew); r.Code != http.StatusOK {
		t.Errorf("the form of a request: %d", r.Code)
	}
	if r := e.get(pathChange); r.Code != http.StatusNotFound {
		t.Errorf("the page of own passwords: %d", r.Code)
	}
	if r := e.act(pathRequestNew, url.Values{"type": {core.RequestObject}, "comment": {"-"}}); r.Code != http.StatusSeeOther {
		t.Errorf("a request: %d", r.Code)
	}
	form := url.Values{"id": {"c1"}, "current": {testPassword}, "otp": {testCode}}
	e.core.set(func(f *fakeCore) {
		f.fail = map[string]error{"copy": coreError(http.StatusServiceUnavailable, "directory_unavailable")}
	})
	r := e.act(pathCopy, form)
	if r.Code != http.StatusServiceUnavailable || r.Header().Get("Content-Disposition") != "" {
		t.Fatalf("no answer of the directory: %d", r.Code)
	}
	e.has(r, "portal.applink.password.down", "portal.copy.download")
	e.hasNot(r, "portal.change.failed.code")
	e.core.set(func(f *fakeCore) { f.fail = nil })
	if r := e.act(pathCopy, form); r.Code != http.StatusOK || r.body != fakeCopy {
		t.Errorf("the copy after it: %d", r.Code)
	}
}
