package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// Differences between the pages of a console link and their mockups.
var (
	// The mockup draws the QR code as a drawing, which is not read, so
	// the lead, the hint and the key read as one text; the page shows an
	// image, whose text is.
	linkAppMockup = map[string][]string{
		"en": {"One app gives the 2FA codes for everything: this console, the password page and the applications that ask for a code. Scan the code with the app or enter the key: JBSW Y3DP EHPK 3PXP 4K2M"},
		"uk": {"Один застосунок дає коди 2FA для всього: цієї консолі, сторінки паролів і застосунків, що просять код. Скануйте код застосунком або введіть ключ: JBSW Y3DP EHPK 3PXP 4K2M"},
	}
	linkAppPage = map[string][]string{
		"en": {"One app gives the 2FA codes for everything: this console, the password page and the applications that ask for a code.",
			"@QR code for the authenticator app", "Scan the code with the app or enter the key: JBSW Y3DP EHPK 3PXP 4K2M"},
		"uk": {"Один застосунок дає коди 2FA для всього: цієї консолі, сторінки паролів і застосунків, що просять код.",
			"@QR-код для застосунку-автентифікатора", "Скануйте код застосунком або введіть ключ: JBSW Y3DP EHPK 3PXP 4K2M"},
	}
)

// TestConnect_MatchesMockups compares the pages of a console link and of
// the own console sign-in with their mockups (SPEC §32.2).
func TestConnect_MatchesMockups(t *testing.T) {
	t.Parallel()
	cases := []struct {
		mockup               string
		open                 func(e *env) resp
		onlyMockup, onlyPage map[string][]string
	}{
		{mockup: "admin-link.html", open: func(e *env) resp { return e.get(pathConnect) }},
		{mockup: "admin-link-password.html", open: func(e *env) resp {
			e.get(pathConnect)
			return e.post(pathConnect, connectForm(testUser, testLink))
		}},
		{mockup: "admin-link-app.html", open: func(e *env) resp {
			e.get(pathConnect)
			e.core.enrollSecret = "JBSWY3DPEHPK3PXP4K2M"
			return e.post(pathLinkPass, linkPasswordForm(consoleNew, consoleNew))
		}, onlyMockup: linkAppMockup, onlyPage: linkAppPage},
		{mockup: "admin-account.html", open: func(e *env) resp {
			e.withPrivacy().signIn()
			return e.get(pathAccount)
		}, onlyPage: map[string][]string{"en": {"Skip to content"}, "uk": {"Перейти до вмісту"}}},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			e := newEnv(t)
			e.lang = langHeader[lang]
			r := tc.open(e)
			name := lang + "/" + tc.mockup
			if r.Code != http.StatusOK {
				t.Fatalf("%s: status %d", name, r.Code)
			}
			webtest.CheckNoInline(t, name, r.body)
			sameText(t, name, pageText(r.body, false), mockupText(t, lang, tc.mockup), tc.onlyMockup[lang], tc.onlyPage[lang])
		}
	}
}

// TestAccount_Page: the own console sign-in of an administrator from the
// directory; the emergency administrator has no such page.
func TestAccount_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if r := e.get(pathAccount); r.Code != http.StatusSeeOther || !strings.HasPrefix(r.Header().Get("Location"), pathSignIn) {
		t.Fatalf("without a session: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.signIn()
	r := e.get(pathAccount)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `<a class="who-name" href="/account">`+testUser+`</a>`) {
		t.Fatalf("the page, or the link in the header: %d", r.Code)
	}
	e.has(r, "account.title", "account.password.title", "account.password.current", "account.app.linked", "account.app.linked_note")

	// Proxy: no console password, the app alone.
	e = newEnv(t)
	e.core.mode = core.ModeProxy
	e.signIn()
	r = e.get(pathAccount)
	e.has(r, "account.app.linked", "account.app.linked_note_proxy")
	e.hasNot(r, "account.password.title")
	if strings.Contains(r.body, `action="/account/password"`) {
		t.Error("proxy: a form of a console password")
	}

	// The emergency administrator: no link in the header, no page.
	e = newEnv(t)
	e.get(pathSignIn)
	r = e.do(http.MethodPost, pathSignIn, url.Values{"csrf": {e.formToken()}, "account": {core.KindEmergency},
		"username": {testUser}, "password": {testPassword}, "otp": {testCode}, "key": {testBrowserKey}})
	if r.Code != http.StatusSeeOther {
		t.Fatalf("emergency sign-in: %d", r.Code)
	}
	if r := e.get(pathHome); strings.Contains(r.body, `href="/account"`) {
		t.Error("the emergency administrator is led to a console sign-in")
	}
	if r := e.get(pathAccount); r.Code != http.StatusNotFound {
		t.Errorf("emergency: %d", r.Code)
	}
}

// TestAccount_Password: the console password changes with the current
// one and a code; every session of the account ends.
func TestAccount_Password(t *testing.T) {
	t.Parallel()
	form := func(current, code, password, repeat string) url.Values {
		return url.Values{"current": {current}, "otp": {code}, "password": {password}, "repeat": {repeat}}
	}
	e := newEnv(t)
	e.signIn()
	for _, tc := range []struct {
		name   string
		form   url.Values
		status int
		key    string
		text   string
		field  string
	}{
		{"no current", form("", testCode, consoleOther, consoleOther), http.StatusBadRequest, "account.error.current", "", "cur"},
		{"empty", form(testPassword, testCode, "", ""), http.StatusBadRequest, "connect.password.error.empty", "", "n"},
		{"mismatch", form(testPassword, testCode, consoleOther, consoleOther+"x"), http.StatusBadRequest, "connect.password.error.mismatch", "", "r"},
		{"wrong current", form("wrong console 1", testCode, consoleOther, consoleOther), http.StatusForbidden, "account.error.wrong", "", "cur"},
		{"wrong code", form(testPassword, "000000", consoleOther, consoleOther), http.StatusForbidden, "account.error.wrong", "", "cur"},
		{"short", form(testPassword, testCode, consoleShort, consoleShort), http.StatusBadRequest, "", "The password is too short: use at least 16 characters.", "n"},
	} {
		r := e.act(pathAccountPassword, tc.form)
		if r.Code != tc.status {
			t.Errorf("%s: %d", tc.name, r.Code)
		}
		if tc.key != "" {
			e.has(r, tc.key)
		}
		if tc.text != "" && !strings.Contains(r.body, tc.text) {
			t.Errorf("%s: the page lacks %q", tc.name, tc.text)
		}
		if !strings.Contains(r.body, `id="`+tc.field+`"`) || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: the field is not marked", tc.name)
		}
		for _, secret := range []string{testPassword, consoleOther, consoleShort} {
			if strings.Contains(r.body, `value="`+secret) {
				t.Errorf("%s: the page repeats a password", tc.name)
			}
		}
	}
	if e.core.consolePassword != "" {
		t.Fatal("a refused change was kept")
	}
	// Without the token of the session nothing changes.
	if r := e.do(http.MethodPost, pathAccountPassword, form(testPassword, testCode, consoleOther, consoleOther)); r.Code != http.StatusForbidden || e.core.called("console-password") != 3 {
		t.Errorf("without the token: %d, %d calls", r.Code, e.core.called("console-password"))
	}
	r := e.act(pathAccountPassword, form(testPassword, testCode, consoleOther, consoleOther))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=console-password" || e.core.consolePassword != consoleOther {
		t.Fatalf("change: %d %q", r.Code, r.Header().Get("Location"))
	}
	if e.cookies[cookieSession] != "" {
		t.Error("the browser kept the session")
	}
	e.has(e.get("/sign-in?notice=console-password"), "signin.notice.console_password")
}

// TestCard_ConsoleSignIn: the card of an account with a role shows its
// console sign-in; only the role admin creates a console link, given as
// the address of the link page, and resets the app.
func TestCard_ConsoleSignIn(t *testing.T) {
	t.Parallel()
	set := testNow.AddDate(0, 0, -30)
	role := func(e *env, origin string) {
		e.core.set(func(f *fakeCore) {
			c := f.cards[dnKoval]
			c.PanelRole, c.Key, c.TOTP = core.RoleViewer, "key-o.koval", origin != ""
			f.cards[dnKoval] = c
			f.admins = append(f.admins, core.Admin{Account: "o.koval", Key: "key-o.koval", Role: core.RoleViewer, Access: core.AccessOK,
				TOTP: origin != "", TOTPOrigin: origin, ConsolePassword: &set, ConsolePasswordApplies: f.mode != core.ModeProxy})
		})
	}
	e := newEnv(t)
	role(e, "link")
	e.signIn()
	r := e.get(cardHref(dnKoval))
	if r.Code != http.StatusOK {
		t.Fatalf("card: %d", r.Code)
	}
	e.has(r, "console.title", "account.app.linked", "console.link.create", "console.link.note", "console.reset", "console.reset_note", "console.password.not_here")
	for _, want := range []string{"Set 30 days ago", `<input type="hidden" name="card" value="` + dnKoval + `">`, `<input type="hidden" name="account" value="o.koval">`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the card lacks %q", want)
		}
	}
	// The app of an account with a role is reset in the console block, not
	// connected or disconnected as a user's own.
	if strings.Contains(r.body, `<h2 id="au-h">`) {
		t.Error("the card shows the app of the account as a user's own")
	}

	r = e.act(pathAdminLink, url.Values{"account": {"o.koval"}, "card": {dnKoval}})
	if r.Code != http.StatusOK || !strings.Contains(r.body, testOrigin+"/connect#"+testLinkCode) {
		t.Fatalf("console link on the card: %d", r.Code)
	}
	e.hasNot(r, "console.link.create")
	if e.core.called("admin-link o.koval") != 1 {
		t.Errorf("calls: %v", e.core.calls)
	}

	// An app connected on the password page alone does not open the
	// console; an operator sees the state and no action.
	e = newEnv(t)
	e.core.role = core.RoleOperator
	role(e, "self")
	e.signIn()
	r = e.get(cardHref(dnKoval))
	e.has(r, "console.title", "console.app.self")
	e.hasNot(r, "console.link.create", "console.reset")
	if r := e.act(pathAdminLink, url.Values{"account": {"o.koval"}, "card": {dnKoval}}); r.Code != http.StatusForbidden {
		t.Errorf("operator creates a console link: %d", r.Code)
	}

	// Nor does an app connected with a link for users.
	e = newEnv(t)
	role(e, "user_link")
	e.signIn()
	r = e.get(cardHref(dnKoval))
	e.has(r, "console.title", "console.app.user_link")
	e.hasNot(r, "account.app.linked")

	// Proxy: no console password; the link connects the app.
	e = newEnv(t)
	e.core.mode = core.ModeProxy
	role(e, "")
	e.signIn()
	r = e.get(cardHref(dnKoval))
	e.has(r, "console.title", "user.app.none", "console.link.note_proxy")
	e.hasNot(r, "account.password.title", "console.reset")
}

// TestPagesWithoutSession_NoMode is TESTING.md 229: the pages before the
// sign-in name no mode in their markup or headers (SPEC §32.6).
func TestPagesWithoutSession_NoMode(t *testing.T) {
	for _, mode := range []string{core.ModeProxy, core.ModeVault, core.ModeStandalone} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			e.core.mode = mode
			pages := []resp{
				e.get(pathSignIn),
				e.get(pathSignIn + "?account=emergency"),
				e.get(pathSignIn + "?notice=console-password"),
				e.get(pathConnect),
				e.get("/no-such-page"),
				e.post(pathSignIn, signInForm(testUser, "S3CR3T-wrong-guess", testCode)),
				e.post(pathConnect, url.Values{"username": {testUser}, "link": {"0000-0000-0000"}}),
			}
			for i, r := range pages {
				text := strings.ToLower(r.body)
				for name, values := range r.Header() {
					text += "\n" + strings.ToLower(name+": "+strings.Join(values, ", "))
				}
				for _, m := range []string{core.ModeProxy, core.ModeVault, core.ModeStandalone} {
					if strings.Contains(text, m) {
						t.Errorf("page %d (%d) names %q", i, r.Code, m)
					}
				}
			}
		})
	}
}
