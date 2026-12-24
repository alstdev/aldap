package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/useragent"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// openSessions are three open sessions of one person.
func openSessions() []core.OpenSession {
	return []core.OpenSession{
		{Current: true, Address: "192.0.2.10", Browser: useragent.Firefox, System: useragent.Linux, Created: testNow.AddDate(0, 0, -1), Seen: testNow},
		{ID: "mark-of-phone", Address: "2001:db8::17", Browser: useragent.Safari, System: useragent.IOS, Created: testNow, Seen: testNow},
		{ID: "mark-of-other", Address: "198.51.100.7", Browser: useragent.Other, System: useragent.Windows, Created: testNow, Seen: testNow},
	}
}

// TestSessions_Account is scenario 466 on the page: every open session
// with its browser, address and times, the one of this browser marked and
// without «End».
func TestSessions_Account(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		e.hasNot(e.get(pathHome), "sessions.title")
		e.core.account.Sessions = openSessions()
		r := e.get(pathHome)
		webtest.CheckNoInline(t, "account", r.body)
		e.has(r, "sessions.title", "portal.sessions.text", "sessions.current", "sessions.end_others")
		_, block, _ := strings.Cut(r.body, `id="sessions"`)
		block, _, _ = strings.Cut(block, "</section>")
		rows := strings.Split(block, "<li>")[1:]
		if len(rows) != 3 || strings.Count(block, e.text("sessions.current")) != 1 || strings.Contains(rows[0], "href=") {
			t.Fatalf("%s: rows %q", lang, rows)
		}
		for i, want := range [][]string{
			{"Firefox, Linux", "192.0.2.10", e.text("sessions.current")},
			{"Safari, iOS", "2001:db8::17", `href="/sessions/end?session=mark-of-phone"`},
			{e.text("sessions.browser") + ", Windows", "198.51.100.7", `href="/sessions/end?session=mark-of-other"`},
		} {
			for _, text := range want {
				if !strings.Contains(rows[i], text) {
					t.Errorf("%s: row %d lacks %s: %s", lang, i, text, rows[i])
				}
			}
		}
		// Alone, there is nothing to end.
		e.core.account.Sessions = openSessions()[:1]
		r = e.get(pathHome)
		e.has(r, "sessions.title", "sessions.current")
		if strings.Contains(r.body, pathSessionsEnd) {
			t.Errorf("%s: a link with nothing to end", lang)
		}
	}
}

// TestSessions_End is scenario 467 on the page: the password and the code
// confirm it, the form sent twice is no error, and an unknown name leads
// back with the same words as a session that is gone.
func TestSessions_End(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.account.Sessions, e.core.account.TOTP = openSessions(), true
	e.signIn()
	page := pathSessionsEnd + "?session=mark-of-phone"
	r := e.get(page)
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "sessions", r.body)
	e.has(r, "portal.sessions.single.title", "portal.sessions.single.text", "portal.sessions.single.submit", "portal.confirm.title")
	for _, want := range []string{"Safari, iOS", "2001:db8::17", `name="session" value="mark-of-phone"`, `name="otp"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if r := e.post(pathSessionsEnd, url.Values{"session": {"mark-of-phone"}, "csrf": {"another"}}); r.Code != http.StatusForbidden {
		t.Fatalf("a foreign token: %d", r.Code)
	}
	for name, form := range map[string]url.Values{
		"no password":      {"session": {"mark-of-phone"}, "otp": {testCode}},
		"a wrong password": {"session": {"mark-of-phone"}, "current": {"Wrong-Password-000"}, "otp": {testCode}},
		"no code":          {"session": {"mark-of-phone"}, "current": {testPassword}},
	} {
		before := e.core.called("sessions-end mark-of-phone")
		r := e.act(pathSessionsEnd, form)
		if r.Code != http.StatusUnauthorized || len(e.core.account.Sessions) != 3 {
			t.Errorf("%s: %d", name, r.Code)
		}
		e.has(r, "portal.change.failed.code", "portal.sessions.single.title")
		if e.core.called("sessions-end mark-of-phone") != before+1 {
			t.Errorf("%s: the core did not see the attempt, so it is not counted", name)
		}
	}
	good := url.Values{"session": {"mark-of-phone"}, "current": {testPassword}, "otp": {testCode}}
	for i := range 2 {
		r = e.act(pathSessionsEnd, good)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=session_ended" || len(e.core.account.Sessions) != 2 {
			t.Fatalf("sending %d: %d %s", i, r.Code, r.Header().Get("Location"))
		}
	}
	e.has(e.get(r.Header().Get("Location")), "sessions.ended")

	// The session that has ended, an unknown name and an endless one.
	for _, id := range []string{"mark-of-phone", "unknown", strings.Repeat("x", 1000)} {
		r := e.get(pathSessionsEnd + "?session=" + id)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=session_gone" {
			t.Errorf("%.20s: %d %s", id, r.Code, r.Header().Get("Location"))
		}
	}
	e.has(e.get(pathHome+"?notice=session_gone"), "sessions.gone")

	r = e.get(pathSessionsEnd)
	e.has(r, "portal.sessions.others.title", "portal.sessions.others.text", "portal.sessions.others.submit")
	r = e.act(pathSessionsEnd, url.Values{"current": {testPassword}, "otp": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=sessions_ended" || len(e.core.account.Sessions) != 1 {
		t.Fatalf("all the others: %d %s", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(r.Header().Get("Location")), "sessions.others_ended")
}
