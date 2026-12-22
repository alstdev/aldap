package portal

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// mockupText returns the visible text of a mockup of docs/ui/mockups.
func mockupText(t *testing.T, lang, name string) []string {
	t.Helper()
	data, err := os.ReadFile("../../../docs/ui/mockups/" + lang + "/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return webtest.VisibleText(reTitle.ReplaceAllString(string(data), ""))
}

var (
	reMenuPanel   = regexp.MustCompile(`(?s)<form class="menu-panel".*?</form>`)
	reTitle       = regexp.MustCompile(`(?s)<title>.*?</title>`)
	reLicenseText = regexp.MustCompile(`(?s)<pre class="license-text">.*?</pre>`)
)

// pageText is the visible text of a page as a mockup draws it: without
// the title of the document (a mockup has its own) and, unless the
// mockup shows the menu open, without the choices of the menu. A license
// text is not read either: the mockup draws it closed.
func pageText(page string, menuOpen bool) []string {
	page = reTitle.ReplaceAllString(page, "")
	page = reLicenseText.ReplaceAllString(page, "")
	if !menuOpen {
		page = reMenuPanel.ReplaceAllString(page, "")
	}
	return webtest.VisibleText(page)
}

// diff returns the texts of a that b lacks, each once.
func diff(a, b []string) []string {
	have := map[string]int{}
	for _, s := range b {
		have[s]++
	}
	var out []string
	for _, s := range a {
		if have[s] > 0 {
			have[s]--
			continue
		}
		out = append(out, s)
	}
	return out
}

// sameText fails unless the page and the mockup read the same, except
// the texts listed: onlyMockup is what the page does not show, onlyPage
// what the page adds.
func sameText(t *testing.T, name string, page, mock, onlyMockup, onlyPage []string) {
	t.Helper()
	if d := diff(diff(mock, page), onlyMockup); len(d) != 0 {
		t.Errorf("%s: the page lacks texts of the mockup:\n  %s", name, strings.Join(d, "\n  "))
	}
	if d := diff(diff(page, mock), onlyPage); len(d) != 0 {
		t.Errorf("%s: the page has texts the mockup lacks:\n  %s", name, strings.Join(d, "\n  "))
	}
	if d := diff(onlyMockup, diff(mock, page)); len(d) != 0 {
		t.Errorf("%s: listed as missing on the page, but shown or not in the mockup:\n  %s", name, strings.Join(d, "\n  "))
	}
	if d := diff(onlyPage, diff(page, mock)); len(d) != 0 {
		t.Errorf("%s: listed as added by the page, but not shown or in the mockup:\n  %s", name, strings.Join(d, "\n  "))
	}
}

var langHeader = map[string]string{"en": "en-GB,en;q=0.9", "uk": "uk-UA,uk;q=0.9,en;q=0.5"}

// texts holds one text per language.
type texts map[string][]string

// Differences between the pages and their mockups.
var (
	// The mark «Code received from the link» is in every page, hidden; the
	// script shows it when it takes the code from the address.
	linkMark = texts{"en": {"Code received from the link"}, "uk": {"Код отримано з посилання"}}
	// The block of a generated password is in the page, hidden, until the
	// script generates one.
	generated = texts{
		"en": {"Generated password It is already entered in both fields below. Save it in a password manager or remember it.", "Copy"},
		"uk": {"Згенерований пароль Його вже введено в обидва поля нижче. Збережіть його в менеджері паролів або запамʼятайте.", "Копіювати"},
	}
	// What a form the browser signs says without scripts, and what it says
	// when the browser cannot sign it: neither is on the screen before.
	signHelp = texts{
		"en": {"This action needs JavaScript. Turn it on in the browser for this page and try again.",
			"This browser cannot confirm the action. Sign in again; if that does not help, use another browser.", "Sign in again"},
		"uk": {"Для цієї дії потрібен JavaScript. Увімкніть його в браузері для цієї сторінки й спробуйте ще раз.",
			"Цей браузер не може підтвердити дію. Увійдіть ще раз; якщо не допоможе, скористайтеся іншим браузером.", "Увійти ще раз"},
	}
	// The copy of the directory holds no display names: the page shows
	// the account name alone.
	accountMockup = texts{"en": {"Jane Smith · j.smith"}, "uk": {"Jane Smith · j.smith"}}
	accountOnly   = texts{"en": {"j.smith"}, "uk": {"j.smith"}}
	// The mockup draws the QR code as a drawing, and drawings are not
	// read; the page shows an image, whose text is.
	qrText = texts{"en": {"@QR code for the authenticator app"}, "uk": {"@QR-код для застосунку-автентифікатора"}}
	// A generated password of an application is new every time: the
	// mockup shows a sample of 24 characters, the page what the fake core
	// generates.
	appValueMockup = texts{"en": {"Vb6$Rk2#mQ9@xT4+Lw7=Hn3?"}, "uk": {"Vb6$Rk2#mQ9@xT4+Lw7=Hn3?"}}
	appValuePage   = texts{"en": {testAppPassword}, "uk": {testAppPassword}}
)

// noticeLang is the language of the notice the browser of the test reads.
func (e *env) noticeLang() string {
	if strings.HasPrefix(e.lang, "uk") {
		return "uk"
	}
	return "en"
}

// TestPages_MatchMockups compares the pages with their mockups, text by
// text, in both languages (SPEC §22.1).
func TestPages_MatchMockups(t *testing.T) {
	t.Parallel()
	cases := []struct {
		mockup string
		// open returns the page the mockup draws.
		open                 func(e *env) resp
		menuOpen             bool
		onlyMockup, onlyPage texts
	}{
		{mockup: "portal-sign-in.html", open: func(e *env) resp { return e.get(pathSignIn) }},
		{mockup: "portal-sign-in-error.html", open: func(e *env) resp {
			return e.post(pathSignIn, signInForm(testUser, "Wrong-Password-000"))
		}},
		{mockup: "portal-sign-in-unavailable.html", open: func(e *env) resp {
			// The directory refuses the service account (SPEC §32.4).
			e.core.failWith("login", coreError(http.StatusServiceUnavailable, "service_refused"))
			return e.post(pathSignIn, signInForm(testUser, "Wrong-Password-000"))
		}},
		{mockup: "portal-sign-in-transition.html", open: func(e *env) resp {
			e.core.info.Transition = true
			return e.get(pathSignIn)
		}},
		{mockup: "portal-set-password.html", open: func(e *env) resp { return e.get(pathLink) }, onlyPage: linkMark},
		{mockup: "portal-set-password-from-link.html", open: func(e *env) resp { return e.get(pathLink) }},
		{mockup: "portal-new-password.html", open: func(e *env) resp {
			return e.post(pathLink, linkForm(testUser, testLink))
		}, onlyPage: generated},
		{mockup: "portal-new-password-required.html", open: func(e *env) resp {
			e.core.step, e.core.required = core.StepSetPassword, true
			e.signIn()
			return e.get(pathNew)
		}, onlyPage: generated},
		{mockup: "portal-account.html", open: func(e *env) resp {
			e.signIn()
			return e.get(pathHome)
		}, onlyMockup: accountMockup, onlyPage: accountOnly},
		{mockup: "portal-account-menu.html", open: func(e *env) resp {
			e.signIn()
			return e.get(pathHome)
		}, menuOpen: true, onlyMockup: accountMockup, onlyPage: accountOnly},
		{mockup: "portal-sign-in-code.html", open: func(e *env) resp {
			e.core.account.TOTP = true
			e.post(pathSignIn, signInForm(testUser, testPassword))
			return e.get(pathCode)
		}},
		{mockup: "portal-change-password.html", open: func(e *env) resp {
			e.core.account.TOTP = true
			e.signIn()
			return e.get(pathChange)
		}, onlyPage: generated},
		{mockup: "portal-connect-app.html", open: func(e *env) resp {
			e.signIn()
			return e.act(pathApp, nil)
		}, onlyPage: qrText},
		{mockup: "portal-notice-public.html", open: func(e *env) resp {
			e.core.notice = loadNotice(e.t, e.noticeLang())
			return e.get(pathNotice)
		}},
		{mockup: "portal-notice.html", open: func(e *env) resp {
			e.core.notice = loadNotice(e.t, e.noticeLang())
			e.signIn()
			return e.get(pathNoticeStep)
		}},
		{mockup: "portal-set-password-notice.html", open: func(e *env) resp {
			e.core.notice = loadNotice(e.t, e.noticeLang())
			return e.post(pathLink, linkForm(testUser, testLink))
		}},
		{mockup: "portal-account-apps.html", open: func(e *env) resp {
			e.signIn()
			withApps(e)
			return e.get(pathHome)
		}, onlyMockup: accountMockup, onlyPage: accountOnly},
		{mockup: "portal-app-password-new.html", open: func(e *env) resp {
			e.core.account.TOTP = true
			e.signIn()
			withApps(e)
			return e.get(pathAppPasswordNew + "?profile=chat")
		}, onlyPage: signHelp},
		{mockup: "portal-app-password-shown.html", open: func(e *env) resp {
			e.core.account.TOTP = true
			e.signIn()
			withApps(e)
			return e.actSigned(pathAppPasswordNew, url.Values{"profile": {"chat"}, "current": {testPassword}, "otp": {testCode}})
		}, onlyMockup: appValueMockup, onlyPage: appValuePage},
		{mockup: "portal-app-password-own.html", open: func(e *env) resp {
			e.core.account.TOTP = true
			e.signIn()
			withApps(e)
			return e.get(pathAppPasswordNew + "?profile=mail")
		}, onlyPage: texts{"en": slices.Concat(generated["en"], signHelp["en"]), "uk": slices.Concat(generated["uk"], signHelp["uk"])}},
		{mockup: "portal-app-password-revoke.html", open: func(e *env) resp {
			e.core.account.TOTP = true
			e.signIn()
			withApps(e)
			return e.get(pathAppPasswordRevoke + "?profile=chat")
		}},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			e := newEnv(t)
			e.lang = langHeader[lang]
			if lang == "uk" {
				e.core.info.SupportContacts = "[контакти з налаштувань]"
			}
			r := tc.open(e)
			name := lang + "/" + tc.mockup
			if r.Code != http.StatusOK && r.Code != http.StatusUnauthorized && r.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s: status %d", name, r.Code)
			}
			webtest.CheckNoInline(t, name, r.body)
			sameText(t, name, pageText(r.body, tc.menuOpen), mockupText(t, lang, tc.mockup), tc.onlyMockup[lang], tc.onlyPage[lang])
		}
	}
}

// TestScript_GeneratedMatchesMockups compares the «New password» page
// after the generator ran with the mockups of both kinds: the password
// and its length are the only texts that differ.
func TestScript_GeneratedMatchesMockups(t *testing.T) {
	t.Parallel()
	cases := []struct{ mockup, kind, sample string }{
		{"portal-new-password-words.html", "words", "Maple-Tiger-Cloud-River-47"},
		{"portal-new-password-chars.html", "chars", "t7#Kq9@vRx2+Wm4=Hc8?"},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			e := newEnv(t)
			e.lang = langHeader[lang]
			if lang == "uk" {
				e.core.info.SupportContacts = "[контакти з налаштувань]"
			}
			got := e.run(webtest.ScriptCase{HTML: e.newPasswordPage(), Steps: []webtest.Step{
				{"click", `[data-kind="` + tc.kind + `"]`}, {"click", "[data-generate]"}, {"get", "#generated", "text"}, {"html"},
			}})
			password, page := got[0].(string), got[1].(string)
			mock := mockupText(t, lang, tc.mockup)
			swap := strings.NewReplacer(tc.sample, password,
				e.text("portal.new.count", "n", len(tc.sample)), e.text("portal.new.count", "n", len(password)))
			for i := range mock {
				mock[i] = swap.Replace(mock[i])
			}
			name := lang + "/" + tc.mockup
			webtest.CheckNoInline(t, name, page)
			sameText(t, name, pageText(page, false), mock, nil, nil)
		}
	}
}
