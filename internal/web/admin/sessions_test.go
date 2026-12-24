package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/useragent"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// openSessions are three open sessions of one administrator.
func openSessions() []core.OpenSession {
	return []core.OpenSession{
		{Current: true, Address: "192.0.2.10", Browser: useragent.Firefox, System: useragent.Linux, Created: testNow.AddDate(0, 0, -1), Seen: testNow},
		{ID: "mark-of-phone", Address: "2001:db8::17", Browser: useragent.Chrome, System: useragent.Android, Created: testNow, Seen: testNow},
		{ID: "mark-of-other", Address: "198.51.100.7", Browser: useragent.Other, System: useragent.Other, Created: testNow, Seen: testNow},
	}
}

// TestAccount_Sessions is scenario 468 in the console: the open sessions
// with a form at every other one, for every role; without another session
// there is nothing to end, and a core without the list shows no block.
func TestAccount_Sessions(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		for _, lang := range []string{"en", "uk"} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.core.role, e.core.sessions = role, openSessions()
			e.signIn()
			r := e.get(pathAccount)
			if r.Code != http.StatusOK {
				t.Fatalf("%s: %d", role, r.Code)
			}
			webtest.CheckNoInline(t, "account", r.body)
			e.has(r, "sessions.title", "account.sessions.text", "sessions.current", "sessions.browser", "sessions.end_others")
			for _, want := range []string{"Firefox, Linux", "Chrome, Android", "192.0.2.10", "2001:db8::17", `value="mark-of-phone"`, `value="mark-of-other"`,
				`aria-label="` + e.text("sessions.end_label", "browser", "Chrome, Android", "address", "2001:db8::17") + `"`} {
				if !strings.Contains(r.body, want) {
					t.Errorf("%s %s: the page lacks %s", role, lang, want)
				}
			}
			if n := strings.Count(r.body, `action="`+pathAccountSessions+`"`); n != 3 {
				t.Errorf("%s: %d forms, want two sessions and all the others", role, n)
			}
		}
	}
	e := newEnv(t)
	e.signIn()
	e.hasNot(e.get(pathAccount), "sessions.title")
	e.core.set(func(f *fakeCore) { f.sessions = openSessions()[:1] })
	r := e.get(pathAccount)
	e.has(r, "sessions.title", "sessions.current")
	e.hasNot(r, "sessions.end_others")
	if strings.Contains(r.body, pathAccountSessions) {
		t.Error("a form with nothing to end")
	}
}

// TestAccount_SessionsEnd: a session ends with a fresh code only; the form
// with the code sent twice is no error, and an unknown name gets the same
// answer as a known one.
func TestAccount_SessionsEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.role, e.core.sessions, e.core.stale = core.RoleViewer, openSessions(), true
	e.signIn()
	one := url.Values{"session": {"mark-of-phone"}}
	if r := e.post(pathAccountSessions, url.Values{"csrf": {"another"}, "session": {"mark-of-phone"}}); r.Code != http.StatusForbidden {
		t.Fatalf("a foreign token: %d", r.Code)
	}
	r := e.act(pathAccountSessions, one)
	if r.Code != http.StatusOK || len(e.core.sessions) != 3 {
		t.Fatalf("without a fresh code: %d", r.Code)
	}
	e.has(r, "stepup.title", "stepup.confirm")
	fields := stepUpFields(t, r.body)
	if fields.Get("session") != "mark-of-phone" || len(fields) != 2 {
		t.Fatalf("the fields of the form: %v", fields)
	}
	fields.Set("otp", "000000")
	if r := e.act(pathAccountSessions, clone(fields)); r.Code != http.StatusForbidden || len(e.core.sessions) != 3 {
		t.Fatalf("a wrong code: %d", r.Code)
	}
	fields.Set("otp", testCode)
	for i := range 2 {
		r = e.act(pathAccountSessions, clone(fields))
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathAccount+"?notice=session-ended" || len(e.core.sessions) != 2 {
			t.Fatalf("sending %d: %d %q", i, r.Code, r.Header().Get("Location"))
		}
	}
	if n := e.core.called("step-up"); n != 2 {
		t.Errorf("%d codes were checked, want the wrong one and the right one", n)
	}
	e.has(e.get(r.Header().Get("Location")), "sessions.ended")
	for _, id := range []string{"unknown", strings.Repeat("x", 1000)} {
		if r := e.act(pathAccountSessions, url.Values{"session": {id}}); r.Header().Get("Location") != pathAccount+"?notice=session-ended" || len(e.core.sessions) != 2 {
			t.Errorf("an unknown name: %d %q", r.Code, r.Header().Get("Location"))
		}
	}
	r = e.act(pathAccountSessions, url.Values{})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathAccount+"?notice=sessions-ended" || len(e.core.sessions) != 1 {
		t.Fatalf("all the others: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(r.Header().Get("Location")), "sessions.others_ended")
}
