package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestHeader_Subtitle: the line under the name of the organization is
// the one of the mode, or the one set for the language of the page
// (SPEC §32.7).
func TestHeader_Subtitle(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, lang string
		standalone bool
		set        map[string]string
		want       string
	}{
		{"vault", "en", false, nil, "Sign-in for work applications"},
		{"vault uk", "uk", false, nil, "Вхід до робочих застосунків"},
		{"standalone", "en", true, nil, "Work account"},
		{"standalone uk", "uk", true, nil, "Робочий обліковий запис"},
		{"set", "en", false, map[string]string{"en": "Staff <sign-in>", "uk": "Вхід"}, "Staff &lt;sign-in&gt;"},
		{"set for another language", "uk", true, map[string]string{"en": "Staff sign-in"}, "Робочий обліковий запис"},
	} {
		e := newEnv(t)
		e.lang = langHeader[tc.lang]
		e.core.info.Standalone, e.core.info.Subtitle = tc.standalone, tc.set
		r := e.get(pathSignIn)
		if !strings.Contains(r.body, `<span class="top-sub">`+tc.want+`</span>`) {
			t.Errorf("%s: the header lacks %q", tc.name, tc.want)
		}
	}
}

// TestHeader_Home: the name of the organization leads to the account
// with a session and to the sign-in without one, and never past a step
// of the sign-in.
func TestHeader_Home(t *testing.T) {
	t.Parallel()
	home := func(r resp) string {
		const mark = `<a class="top-org" href="`
		i := strings.Index(r.body, mark)
		if i < 0 {
			return ""
		}
		rest := r.body[i+len(mark):]
		return rest[:strings.IndexByte(rest, '"')]
	}
	e := newEnv(t)
	if got := home(e.get(pathSignIn)); got != pathSignIn {
		t.Errorf("without a session: %q", got)
	}
	// The step of the code: the session exists, the account does not
	// open yet.
	e.core.account.TOTP = true
	if r := e.post(pathSignIn, signInForm(testUser, testPassword)); r.Header().Get("Location") != pathCode {
		t.Fatalf("first step: %d %q", r.Code, r.Header().Get("Location"))
	}
	if got := home(e.get(pathCode)); got != pathSignIn {
		t.Errorf("from the step of the code: %q", got)
	}
	e = newEnv(t)
	e.signIn()
	if got := home(e.get(pathHome)); got != pathHome {
		t.Errorf("with a session: %q", got)
	}
	if got := home(e.get(pathChange)); got != pathHome {
		t.Errorf("a page of the session: %q", got)
	}
}

// TestSignIn_NoLinkApp: an account with a role in the console and no app
// connected with a link learns what to do; nothing opens.
func TestSignIn_NoLinkApp(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.core.notice = loadNotice(t, lang)
		e.core.failWith("login", coreError(http.StatusForbidden, "totp_required"))
		r := e.post(pathSignIn, signInForm(testUser, testPassword))
		if r.Code != http.StatusForbidden || e.cookies[cookieSession] != "" {
			t.Fatalf("%s: %d, session %q", lang, r.Code, e.cookies[cookieSession])
		}
		e.has(r, "portal.nocode.title", "portal.nocode.text", "portal.code.another")
		if strings.Contains(r.body, `name="password"`) {
			t.Errorf("%s: the page asks for a password again", lang)
		}
		if tag := reBody.FindString(r.body); tag != bodyTag("portal look", "plain", "blue", "soft") {
			t.Errorf("%s: the page looks like a step of the sign-in: %s", lang, tag)
		}
		name := lang + "/portal-sign-in-no-code.html"
		webtest.CheckNoInline(t, name, r.body)
		sameText(t, name, pageText(r.body, false), mockupText(t, lang, "portal-sign-in-no-code.html"), nil, nil)
	}
}

// TestAccount_Role: the account of an administrator shows the app
// connected with a link and no button to connect another; the notice of
// one code closes once.
func TestAccount_Role(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range []struct {
			mockup string
			merged bool
		}{{"portal-account-admin.html", false}, {"portal-account-merged.html", true}} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			if lang == "uk" {
				e.core.info.SupportContacts = "[контакти з налаштувань]"
			}
			e.core.notice = loadNotice(t, lang)
			e.core.read = e.core.notice.Version
			e.core.privacy = &core.PortalPrivacy{ChangeDays: 7}
			e.core.account.TOTP, e.core.account.TOTPOrigin = true, "link"
			e.core.account.Console, e.core.account.Merged = true, tc.merged
			e.signIn()
			r := e.get(pathHome)
			name := lang + "/" + tc.mockup
			if r.Code != http.StatusOK {
				t.Fatalf("%s: status %d", name, r.Code)
			}
			if strings.Contains(r.body, `action="/app"`) {
				t.Errorf("%s: a role account may connect another app", name)
			}
			webtest.CheckNoInline(t, name, r.body)
			sameText(t, name, pageText(r.body, false), mockupText(t, lang, tc.mockup), nil, nil)
		}
	}

	e := newEnv(t)
	e.core.account.TOTP, e.core.account.Console, e.core.account.Merged = true, true, true
	e.signIn()
	if r := e.post("/totp/merged", url.Values{"csrf": {"x"}}); r.Code != http.StatusForbidden || e.core.called("merged") != 0 {
		t.Fatalf("closed without the token of the session: %d", r.Code)
	}
	r := e.act("/totp/merged", nil)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome || e.core.called("merged") != 1 {
		t.Fatalf("close: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.hasNot(e.get(pathHome), "portal.merged.title")
}

// TestLink_RoleAsksForCode: a password link of an account whose app was
// connected with a link asks for a code of that app with the password.
func TestLink_RoleAsksForCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.linkCode = true
	e.get(pathLink)
	r := e.post(pathLink, linkForm(testUser, testLink))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="with_code" value="1"`) || !strings.Contains(r.body, `name="otp"`) {
		t.Fatalf("the page of the new password asks for no code: %d", r.Code)
	}
	form := linkPasswordForm(testUser, testLink, newPassword)
	form.Set("with_code", "1")
	form.Set("otp", "000000")
	r = e.post(pathLinkNew, form)
	if r.Code != http.StatusUnauthorized || !strings.Contains(r.body, `name="otp"`) || e.core.linkUsed {
		t.Fatalf("wrong code: %d", r.Code)
	}
	e.has(r, "portal.code.invalid")
	form.Set("otp", testCode)
	r = e.post(pathLinkNew, form)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=saved" || !e.core.linkUsed {
		t.Fatalf("right code: %d %q", r.Code, r.Header().Get("Location"))
	}

	// An account without such an app: no field for a code.
	e = newEnv(t)
	e.get(pathLink)
	if r := e.post(pathLink, linkForm(testUser, testLink)); strings.Contains(r.body, `name="otp"`) {
		t.Error("the page asks for a code without an app connected with a link")
	}
}

// TestPagesWithoutSession_NoMode is TESTING.md 229: the pages before the
// sign-in name no mode in their markup or headers (SPEC §32.6).
func TestPagesWithoutSession_NoMode(t *testing.T) {
	for _, tc := range []struct {
		name       string
		standalone bool
		down       bool
	}{{"vault", false, false}, {"standalone", true, false}, {"unavailable", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.core.info.Standalone = tc.standalone
			if tc.down {
				e.core.failWith("info", core.ErrUnavailable)
			}
			pages := []resp{
				e.get(pathSignIn),
				e.get(pathLink),
				e.get(pathNotice),
				e.get("/no-such-page"),
				e.post(pathSignIn, url.Values{"username": {"u"}, "password": {"S3CR3T-wrong-guess"}}),
			}
			for i, r := range pages {
				text := strings.ToLower(r.body)
				for name, values := range r.Header() {
					text += "\n" + strings.ToLower(name+": "+strings.Join(values, ", "))
				}
				for _, m := range []string{"proxy", "vault", "standalone"} {
					if strings.Contains(text, m) {
						t.Errorf("page %d (%d) names %q", i, r.Code, m)
					}
				}
			}
		})
	}
}
