package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// Systems of the tests: one the administrator set up, one the person
// connected and one the person may connect.
const (
	systemNotify = "Notifications"
	systemPhone  = "Service desk"
	systemChat   = "Messenger & co"
)

// withSystems gives the person systems that show the requests, and a
// request that is answered in one of them.
func withSystems(e *env) {
	since := testNow.Add(-48 * time.Hour)
	withRequests(e, requestOne, requestTwo)
	e.core.set(func(f *fakeCore) {
		f.account.Systems = []core.PortalSystem{
			{Name: systemNotify, Fields: []string{"mail", "name"}},
			{Name: systemPhone, Decides: true, Pairs: true, Since: &since},
			{Name: systemChat, Decides: true, Fields: []string{"login"}, Pairs: true}}
		f.approvals.Requests[1].Elsewhere, f.approvals.Requests[1].Systems = true, []string{systemPhone, systemChat}
		f.approvals.Windows = []core.PortalWindow{{App: "router", Title: "Router", OpenForS: 90, Elsewhere: true, Systems: []string{systemPhone}},
			{App: "switch", Title: "Switch", OpenForS: 90, Elsewhere: true}}
	})
}

func systemForm(name, code string) url.Values {
	return url.Values{"system": {name}, "otp": {code}}
}

// TestSystems_Home is TESTING 323 and 365: the page tells which systems
// show the requests, what each is told and what the person can do.
func TestSystems_Home(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.hasNot(e.get(pathHome), "portal.systems.title")
	withSystems(e)
	r := e.get(pathHome)
	e.has(r, "portal.systems.title", "portal.systems.shows", "portal.systems.decides", "portal.systems.admin", "portal.systems.none")
	for _, want := range []string{
		"Connected 8 Dec", "Also gets about you: the email address, the full name.",
		`href="/systems/remove?system=Service&#43;desk" aria-label="Disconnect the system Service desk"`,
		`href="/systems/new?system=Messenger&#43;%26&#43;co" aria-label="Connect the system Messenger &amp; co"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if n := strings.Count(r.body, `href="/systems/`); n != 2 {
		t.Errorf("%d actions; the system of the administrator has none", n)
	}
	// Without 2FA nothing can be connected, and the page says why.
	e.core.set(func(f *fakeCore) { f.account.TOTP, f.account.Systems[1].Since = false, nil })
	r = e.get(pathHome)
	e.has(r, "portal.systems.no_app")
	if strings.Contains(r.body, `href="/systems/`) {
		t.Error("an action without 2FA")
	}
}

// TestSystems_Connect is TESTING 365: the code is made for a 2FA code and
// the signature, shown once, and the page warns not to pass it on.
func TestSystems_Connect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withSystems(e)
	e.signIn()
	page := pathSystemNew + "?" + url.Values{"system": {systemChat}}.Encode()
	r := e.get(page)
	e.has(r, "portal.systems.new.text", "portal.systems.new.submit")
	if !strings.Contains(r.body, `data-page-sign="system" data-sign-digest="Messenger &amp; co"`) {
		t.Errorf("the form is signed for another system\n%s", r.body)
	}
	if r := e.act(pathSystemNew, systemForm(systemChat, testCode)); r.Code != http.StatusForbidden || strings.Contains(r.body, systemCode) {
		t.Errorf("without a signature: %d", r.Code)
	}
	for _, code := range []string{"", "123", "000000"} {
		r := e.actSigned(pathSystemNew, systemForm(systemChat, code))
		if r.Code != http.StatusUnauthorized || strings.Contains(r.body, systemCode) {
			t.Errorf("code %q: %d", code, r.Code)
		}
		e.has(r, "portal.change.failed.code")
	}
	r = e.actSigned(pathSystemNew, systemForm(systemChat, testCode))
	if r.Code != http.StatusOK || !strings.Contains(r.body, systemCode) || !strings.Contains(r.body, "data-copy=\"system-code\"") {
		t.Fatalf("the code: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.systems.shown.warning_decides", "portal.systems.shown.done")
	if until := testNow.Add(10 * time.Minute).Local().Format("15:04"); !strings.Contains(r.body, until) {
		t.Errorf("the page lacks the term %s", until)
	}
	if strings.Contains(e.get(page).body, systemCode) || strings.Contains(e.get(pathHome).body, systemCode) {
		t.Error("the code is shown again")
	}
}

// TestSystems_Disconnect is TESTING 365: the person ends a connection after
// a confirmation, and doing it twice is no failure.
func TestSystems_Disconnect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withSystems(e)
	e.signIn()
	page := pathSystemRemove + "?" + url.Values{"system": {systemPhone}}.Encode()
	e.has(e.get(page), "portal.systems.remove.text", "portal.systems.remove.decides", "portal.systems.remove.submit")
	if r := e.post(pathSystemRemove, url.Values{"system": {systemPhone}, "csrf": {"another"}}); r.Code != http.StatusForbidden {
		t.Errorf("a foreign form: %d", r.Code)
	}
	r := e.act(pathSystemRemove, url.Values{"system": {systemPhone}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=system_removed" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(pathHome + "?notice=system_removed")
	e.has(r, "portal.systems.removed")
	if strings.Contains(r.body, `href="/systems/remove`) {
		t.Error("still connected")
	}
	// Another tab, or a second press.
	for _, r := range []resp{e.get(page), e.act(pathSystemRemove, url.Values{"system": {systemPhone}})} {
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
			t.Errorf("a second time: %d %q", r.Code, r.Header().Get("Location"))
		}
	}
}

// TestSystems_Refused: only a system the person may connect has a page, in
// the state the page is about.
func TestSystems_Refused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withSystems(e)
	e.signIn()
	long := strings.Repeat("a", maxSystem+1)
	for _, path := range []string{pathSystemNew, pathSystemRemove} {
		for _, name := range []string{"", "another", systemNotify, long} {
			if r := e.get(path + "?" + url.Values{"system": {name}}.Encode()); r.Code != http.StatusNotFound {
				t.Errorf("GET %s of %.20q: %d", path, name, r.Code)
			}
			if r := e.actSigned(path, systemForm(name, testCode)); r.Code != http.StatusNotFound {
				t.Errorf("POST %s of %.20q: %d", path, name, r.Code)
			}
		}
	}
	home := func(what string, r resp) {
		t.Helper()
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
			t.Errorf("%s: %d %q", what, r.Code, r.Header().Get("Location"))
		}
	}
	home("a connected system", e.get(pathSystemNew+"?system="+url.QueryEscape(systemPhone)))
	home("a system that is not connected", e.get(pathSystemRemove+"?system="+url.QueryEscape(systemChat)))
	// The network changed, or the browser has no key: the page says what to
	// do before a code is typed, and at the last moment too.
	chat := pathSystemNew + "?system=" + url.QueryEscape(systemChat)
	for err, text := range map[error]string{core.ErrAddress: "portal.sign.address", core.ErrSessionKey: "portal.sign.nokey"} {
		e.core.failWith("challenge", err)
		for name, r := range map[string]resp{"page": e.get(chat), "form": e.actSigned(pathSystemNew, systemForm(systemChat, testCode))} {
			if r.Code != http.StatusForbidden || strings.Contains(r.body, `name="otp"`) || strings.Contains(r.body, systemCode) {
				t.Errorf("%v, %s: %d", err, name, r.Code)
			}
			e.has(r, text, "portal.sign.again")
		}
		e.core.failWith("challenge", nil)
	}
	// The system left the configuration between the page and the button.
	e.core.set(func(f *fakeCore) { f.gone = true })
	if r := e.actSigned(pathSystemNew, systemForm(systemChat, testCode)); r.Code != http.StatusNotFound {
		t.Errorf("a system that is gone: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) { f.account.TOTP = false })
	home("without 2FA", e.get(chat))
}

// TestSystems_DirectorySession: a session the password of the directory
// opened connects and disconnects a system too.
func TestSystems_DirectorySession(t *testing.T) {
	t.Parallel()
	e := directoryEnv(t, false, true)
	withSystems(e)
	if r := e.post(pathSignIn, codeForm(testUser, testPassword, testCode)); r.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d\n%s", r.Code, r.body)
	}
	if r := e.actSigned(pathSystemNew, systemForm(systemChat, testCode)); r.Code != http.StatusOK || !strings.Contains(r.body, systemCode) {
		t.Errorf("connect: %d", r.Code)
	}
	if r := e.act(pathSystemRemove, url.Values{"system": {systemPhone}}); r.Code != http.StatusSeeOther {
		t.Errorf("disconnect: %d", r.Code)
	}
}

// TestSystems_Elsewhere is TESTING 313: a request and an application that
// take no answer from this page have no buttons; the page says where the
// person answers.
func TestSystems_Elsewhere(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withSystems(e)
	e.signIn()
	r := e.get(pathApprove)
	for _, want := range []string{"You can answer this request here: Service desk, Messenger &amp; co.", "You open the sign-in to this application here: Service desk."} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	e.has(r, "portal.approvals.nowhere")
	if n := strings.Count(r.body, `action="/approve"`); n != 3 { // of the first request
		t.Errorf("%d answers", n)
	}
	if strings.Contains(r.body, `action="/approve/window"`) {
		t.Error("the page opens the sign-in")
	}
	// Sign-in opened there closes here all the same.
	until := testNow.Add(time.Minute)
	e.core.set(func(f *fakeCore) { f.approvals.Windows[0].OpenUntil = &until })
	r = e.get(pathApprove)
	if strings.Count(r.body, `action="/approve/window"`) != 1 || !strings.Contains(r.body, `value="closed"`) {
		t.Error("an open sign-in has no button to close it")
	}
}
