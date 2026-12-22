package portal

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// withWindows gives the person two applications whose sign-in they open
// ahead, the second one open, with an attempt and a sign-in.
func withWindows(e *env) {
	until := testNow.Add(2 * time.Minute)
	e.core.set(func(f *fakeCore) {
		f.account.TOTP = true
		f.account.ApprovalsAhead = []string{"Router", "Switch"}
		f.approvals = &core.PortalApprovals{Coded: true,
			Windows: []core.PortalWindow{{App: "router", Title: "Router", OpenForS: 90}, {App: "switch", Title: "Switch", OpenForS: 120, OpenUntil: &until}},
			SignIns: []core.PortalSignIn{{ID: requestOne, Title: "Router", ClientIP: "198.51.100.7", At: testNow, Count: 3, Refused: true},
				{ID: requestTwo, Title: "Switch", ClientIP: "198.51.100.8", At: testNow, Count: 1}}}
	})
}

func windowForm(app, set string) url.Values { return url.Values{"app": {app}, "set": {set}} }

// TestWindows_Page: each application has a button that opens or closes its
// sign-in, signed for that application, and the list tells an attempt from
// a sign-in (SPEC §36.5, TESTING 350, 351).
func TestWindows_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withWindows(e)
	e.signIn()
	r := e.get(pathApprove)
	if r.Code != http.StatusOK {
		t.Fatalf("%d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.approvals.ahead.title", "portal.approvals.ahead.open", "portal.approvals.ahead.close", "portal.approvals.ahead.list",
		"portal.approvals.ahead.used", "portal.approvals.ahead.attempt")
	// Nobody asks this person, so nothing is said about requests.
	e.hasNot(r, "portal.approvals.none", "portal.approvals.text")
	for _, want := range []string{`data-sign-digest="open:router"`, `data-sign-digest="close:switch"`, "90 seconds", "Open until " + testNow.Add(2*time.Minute).Local().Format("15:04:05"),
		`data-sign-digest="not_me:` + requestOne + `"`, ", 3 times in all", "198.51.100.8"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page has no %q\n%s", want, r.body)
		}
	}
	r = e.get(pathHome)
	if !strings.Contains(r.body, "Router, Switch") || !strings.Contains(r.body, `href="/approve#open"`) {
		t.Errorf("the home page does not lead there\n%s", r.body)
	}
	e.hasNot(r, "portal.approvals.home.none")
}

// TestWindows_Actions: a person opens and closes sign-in and disowns a
// sign-in; every action is signed and tells what it did (TESTING 350, 351,
// 359).
func TestWindows_Actions(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		path, notice string
		form         url.Values
		text         string
		call         string
	}{
		"open":   {pathWindow, noticeOpened, windowForm("router", noticeOpened), "portal.approvals.ahead.opened", "window router true"},
		"close":  {pathWindow, noticeClosed, windowForm("switch", noticeClosed), "portal.approvals.ahead.closed", "window switch false"},
		"disown": {pathNotMe, noticeAlarm, url.Values{"id": {requestTwo}}, "portal.approvals.ahead.alarm", "disown"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			withWindows(e)
			e.signIn()
			if r := e.act(tc.path, tc.form); r.Code != http.StatusForbidden {
				t.Errorf("without a signature: %d", r.Code)
			}
			form := url.Values{}
			for k, v := range tc.form {
				form[k] = slices.Clone(v)
			}
			form.Set("csrf", "another")
			if r := e.actSigned(tc.path, form); r.Code != http.StatusForbidden {
				t.Errorf("a foreign form: %d", r.Code)
			}
			r := e.actSigned(tc.path, tc.form)
			if want := pathApprove + "?notice=" + tc.notice; r.Code != http.StatusSeeOther || r.Header().Get("Location") != want {
				t.Fatalf("%d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
			}
			if n := e.core.called(tc.call); n != 2 { // once without a signature
				t.Errorf("%d calls %q", n, tc.call)
			}
			r = e.get(r.Header().Get("Location"))
			e.has(r, tc.text)
			if got := strings.Contains(r.body, `btn panel-action link-start" href="`+pathChange+`"`); got != (tc.notice == noticeAlarm) {
				t.Errorf("the way to change the password: %v", got)
			}
			if tc.notice == noticeOpened {
				return // opened anew
			}
			if r = e.actSigned(tc.path, tc.form); r.Code != http.StatusConflict {
				t.Errorf("a second time: %d", r.Code)
			}
			e.has(r, "portal.approvals.ahead.gone")
		})
	}
}

// TestWindows_DirectorySession: a session the password of the directory
// opened does the same, although the pages of own passwords do not exist
// for it.
func TestWindows_DirectorySession(t *testing.T) {
	t.Parallel()
	e := directoryEnv(t, false, true)
	withWindows(e)
	if r := e.post(pathSignIn, codeForm(testUser, testPassword, testCode)); r.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d\n%s", r.Code, r.body)
	}
	if r := e.get(pathChange); r.Code != http.StatusNotFound {
		t.Fatalf("the page of the own password: %d", r.Code)
	}
	for _, tc := range []struct {
		path string
		form url.Values
	}{{pathWindow, windowForm("router", noticeOpened)}, {pathWindow, windowForm("switch", noticeClosed)}, {pathNotMe, url.Values{"id": {requestTwo}}}} {
		if r := e.actSigned(tc.path, tc.form); r.Code != http.StatusSeeOther {
			t.Errorf("%s %v: %d\n%s", tc.path, tc.form, r.Code, r.body)
		}
	}
}

// TestWindows_Refused: broken forms, a session without a 2FA code and a
// pause open nothing.
func TestWindows_Refused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withWindows(e)
	e.signIn()
	for name, tc := range map[string]struct {
		path string
		form url.Values
		code int
	}{
		"no application":      {pathWindow, windowForm("", noticeOpened), http.StatusBadRequest},
		"no action":           {pathWindow, windowForm("router", ""), http.StatusBadRequest},
		"another action":      {pathWindow, windowForm("router", "alarm"), http.StatusBadRequest},
		"another application": {pathWindow, windowForm("mail", noticeOpened), http.StatusNotFound},
		"no sign-in":          {pathNotMe, url.Values{}, http.StatusBadRequest},
		"a short sign-in":     {pathNotMe, url.Values{"id": {"0123"}}, http.StatusBadRequest},
	} {
		if r := e.actSigned(tc.path, tc.form); r.Code != tc.code {
			t.Errorf("%s: %d, want %d", name, r.Code, tc.code)
		}
	}
	until := testNow.Add(30 * time.Minute)
	e.core.set(func(f *fakeCore) { f.approvals.PausedUntil = &until })
	if r := e.actSigned(pathWindow, windowForm("router", noticeOpened)); r.Code != http.StatusConflict || !strings.Contains(r.body, "do not let you in") {
		t.Errorf("a pause: %d\n%s", r.Code, r.body)
	}
	e.core.set(func(f *fakeCore) { f.approvals.Coded = false })
	r := e.actSigned(pathWindow, windowForm("router", noticeOpened))
	if r.Code != http.StatusForbidden || strings.Contains(r.body, "Router") {
		t.Errorf("a session without a code: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.approvals.code.title")
	e.core.set(func(f *fakeCore) {
		if f.approvals.Windows[0].OpenUntil != nil {
			t.Error("the sign-in was opened")
		}
	})
}

// TestWindows_Changed: an opened or ended window and a new sign-in are
// changes of the open page.
func TestWindows_Changed(t *testing.T) {
	t.Parallel()
	until := testNow.Add(time.Minute)
	base := func() core.PortalApprovals {
		return core.PortalApprovals{Coded: true, Windows: []core.PortalWindow{{App: "router"}}, SignIns: []core.PortalSignIn{{ID: requestOne, Count: 1}}}
	}
	was := base()
	for name, change := range map[string]func(a *core.PortalApprovals){
		"opened": func(a *core.PortalApprovals) { a.Windows[0].OpenUntil = &until }, "again": func(a *core.PortalApprovals) { a.SignIns[0].Count++ },
		"new": func(a *core.PortalApprovals) {
			a.SignIns = append(a.SignIns, core.PortalSignIn{ID: requestTwo, Count: 1})
		},
	} {
		now := base()
		if approvalsState(&was) != approvalsState(&now) {
			t.Fatal("the same list is a change")
		}
		if change(&now); approvalsState(&was) == approvalsState(&now) {
			t.Errorf("%s: no change", name)
		}
	}
}
