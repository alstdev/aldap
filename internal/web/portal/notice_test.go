package portal

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// noticeEnv returns a browser of an account that has not read version 4
// of the notice in lang.
func noticeEnv(t *testing.T, lang string) *env {
	t.Helper()
	e := newEnv(t)
	e.lang = lang
	n := loadNotice(t, lang)
	e.core.set(func(f *fakeCore) { f.notice = n })
	return e
}

// TestNotice_Public: the notice in force is open without sign-in, in the
// language of the page; every page links to it once a version exists.
func TestNotice_Public(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// No version yet: no link and no page.
	r := e.get(pathSignIn)
	if strings.Contains(r.body, `href="/notice"`) {
		t.Error("a link to a notice that does not exist")
	}
	if r := e.get(pathNotice); r.Code != http.StatusNotFound {
		t.Errorf("no version: %d", r.Code)
	}

	e = noticeEnv(t, "uk")
	r = e.get(pathNotice)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "portal.notice.title")
	for _, want := range []string{"Версія 4 від 14 груд. 2026", "Хто обробляє", `<span class="mono">privacy@example.org</span>`,
		"<li>Пошта: імʼя користувача, електронна пошта, імʼя, прізвище</li>", "На сервері організації в Україні."} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// The text names the button «I have read it»; the page has no form.
	e.hasNot(r, "portal.notice.lead.step", "portal.notice.next")
	if strings.Contains(r.body, "<form class=\"single-form\"") {
		t.Error("the public notice has a form")
	}
	if call, _ := e.core.lastCall(); call != "notice uk" {
		t.Errorf("the notice was asked as %q", call)
	}
	// The link is first in the line under the page.
	r = e.get(pathSignIn)
	at := strings.Index(r.body, `<footer class="foot">`)
	if at < 0 {
		t.Fatal("no footer")
	}
	foot := r.body[at:]
	if !strings.HasPrefix(foot, `<footer class="foot"><a href="/notice">`+e.text("portal.notice.title")+`</a><a href="`+testTerms) {
		t.Errorf("footer: %.200s", foot)
	}
	// The core is down: the page of the failure.
	e.core.failWith("notice", core.ErrUnavailable)
	if r := e.get(pathNotice); r.Code != http.StatusServiceUnavailable {
		t.Errorf("core down: %d", r.Code)
	}
}

// TestNotice_AfterSignIn: a person who has not read the version in force
// reads it before the account opens; «Sign out» ends the session.
func TestNotice_AfterSignIn(t *testing.T) {
	t.Parallel()
	e := noticeEnv(t, "en")
	r := e.post(pathSignIn, signInForm(testUser, testPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNoticeStep {
		t.Fatalf("sign-in: %d %q", r.Code, r.Header().Get("Location"))
	}
	// The account stays closed until the notice is read.
	for _, target := range []string{pathHome, pathChange, pathNew, pathCode} {
		if r := e.get(target); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNoticeStep {
			t.Errorf("%s before the notice: %d %q", target, r.Code, r.Header().Get("Location"))
		}
	}
	if n := e.core.called("account"); n != 0 {
		t.Errorf("the account was read %d times before the notice", n)
	}
	r = e.get(pathNoticeStep)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "portal.notice.title", "portal.notice.lead.step", "portal.notice.read", "portal.notice.sign_out")
	for _, want := range []string{"Version 4 of 14 Dec 2026", `action="/sign-in/notice"`, `name="version" value="4"`,
		`name="csrf" value="` + testCSRF + `"`, `action="/sign-out"`, "Who receives the data"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// A form without the token of the session is refused.
	if r := e.do(http.MethodPost, pathNoticeStep, url.Values{"version": {"4"}, "csrf": {"x"}}); r.Code != http.StatusForbidden || e.core.called("notice-ack") != 0 {
		t.Errorf("no token: %d", r.Code)
	}
	if r := e.act(pathNoticeStep, url.Values{"version": {"four"}}); r.Code != http.StatusBadRequest || e.core.called("notice-ack") != 0 {
		t.Errorf("bad version: %d", r.Code)
	}
	// A version published meanwhile is shown instead.
	e.core.set(func(f *fakeCore) { f.notice.Version = 5 })
	r = e.act(pathNoticeStep, url.Values{"version": {"4"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNoticeStep {
		t.Fatalf("old version: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.get(pathNoticeStep); !strings.Contains(r.body, `name="version" value="5"`) {
		t.Error("the new version is not shown")
	}
	r = e.act(pathNoticeStep, url.Values{"version": {"5"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Fatalf("read: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.get(pathHome); r.Code != http.StatusOK {
		t.Errorf("account after the notice: %d", r.Code)
	}
	// A second click on «I have read it» finds the step closed.
	if r := e.act(pathNoticeStep, url.Values{"version": {"5"}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("second click: %d %q", r.Code, r.Header().Get("Location"))
	}

	// «Sign out» on the notice ends the session.
	e = noticeEnv(t, "en")
	e.signIn()
	r = e.act(pathSignOut, nil)
	if r.Code != http.StatusSeeOther || e.core.called("logout") != 1 || e.cookies[cookieSession] != "" {
		t.Errorf("sign-out: %d %v", r.Code, e.cookies)
	}
}

// TestNotice_StepsOrder: with 2FA the notice comes after the code, and a
// password that must be changed after the notice.
func TestNotice_StepsOrder(t *testing.T) {
	t.Parallel()
	e := noticeEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.account.TOTP = true })
	r := e.post(pathSignIn, signInForm(testUser, testPassword))
	if r.Header().Get("Location") != pathCode {
		t.Fatalf("first step: %q", r.Header().Get("Location"))
	}
	if r := e.get(pathNoticeStep); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathCode {
		t.Errorf("notice before the code: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.act(pathCode, otpForm(testCode))
	if r.Header().Get("Location") != pathNoticeStep {
		t.Fatalf("after the code: %q", r.Header().Get("Location"))
	}

	e = noticeEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.step, f.required = core.StepSetPassword, true })
	if got := e.signIn(); got != pathNoticeStep {
		t.Fatalf("sign-in: %q", got)
	}
	r = e.act(pathNoticeStep, url.Values{"version": {"4"}})
	if r.Header().Get("Location") != pathNew {
		t.Fatalf("after the notice: %q", r.Header().Get("Location"))
	}
	if r := e.get(pathNew); r.Code != http.StatusOK {
		t.Errorf("new password after the notice: %d", r.Code)
	}
}

// TestNotice_Link is scenario 238: in the password link flow the notice
// comes before the new password, and the link stays valid.
func TestNotice_Link(t *testing.T) {
	t.Parallel()
	e := noticeEnv(t, "uk")
	r := e.post(pathLink, linkForm(testUser, testLink))
	if r.Code != http.StatusOK {
		t.Fatalf("link check: %d", r.Code)
	}
	e.has(r, "portal.notice.title", "portal.notice.lead.link", "portal.notice.read", "portal.notice.next")
	e.hasNot(r, "portal.notice.sign_out", "portal.new.submit")
	for _, want := range []string{`action="/set-password/notice"`, `name="username" value="` + testUser + `"`,
		`name="code" value="` + testLink + `"`, `name="version" value="4"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// A wrong pair reads as any wrong pair.
	f := linkForm(testUser, "WRONG-CODE-0000")
	f.Set("version", "4")
	if r := e.post(pathLinkNotice, f); r.Code != http.StatusUnauthorized || !strings.Contains(r.body, e.text("portal.link.invalid")) {
		t.Errorf("wrong pair: %d", r.Code)
	}
	// The password before the notice: the notice again.
	r = e.post(pathLinkNew, linkPasswordForm(testUser, testLink, newPassword))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `action="/set-password/notice"`) {
		t.Fatalf("password before the notice: %d", r.Code)
	}
	f = linkForm(testUser, testLink)
	f.Set("version", "4")
	r = e.post(pathLinkNotice, f)
	if r.Code != http.StatusOK {
		t.Fatalf("read: %d", r.Code)
	}
	e.has(r, "portal.new.title", "portal.new.submit")
	if !strings.Contains(r.body, `name="code" value="`+testLink+`"`) {
		t.Error("the form of the new password lost the link")
	}
	r = e.post(pathLinkNew, linkPasswordForm(testUser, testLink, newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=saved" {
		t.Fatalf("password: %d %q", r.Code, r.Header().Get("Location"))
	}
	// Read once, the notice is not asked again.
	e.core.set(func(f *fakeCore) { f.linkUsed = false })
	r = e.post(pathLink, linkForm(testUser, testLink))
	e.hasNot(r, "portal.notice.lead.link")
	e.has(r, "portal.new.submit")
}

// TestNotice_LinkChanged: a version published between the steps of the
// link flow is shown before the password.
func TestNotice_LinkChanged(t *testing.T) {
	t.Parallel()
	e := noticeEnv(t, "en")
	e.post(pathLink, linkForm(testUser, testLink))
	e.core.set(func(f *fakeCore) { f.notice.Version = 5 })
	f := linkForm(testUser, testLink)
	f.Set("version", "4")
	r := e.post(pathLinkNotice, f)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="version" value="5"`) {
		t.Fatalf("old version: %d", r.Code)
	}
	if e.core.read != 0 {
		t.Error("an old version was recorded")
	}
	e.core.failWith("link-notice", errors.New("network"))
	f.Set("version", "5")
	if r := e.post(pathLinkNotice, f); r.Code != http.StatusServiceUnavailable {
		t.Errorf("core down: %d", r.Code)
	}
}
