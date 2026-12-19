package portal

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// codeEnv returns a browser whose sign-in waits for the 2FA code.
func codeEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.account.TOTP = true })
	r := e.post(pathSignIn, signInForm(testUser, testPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathCode {
		t.Fatalf("first step: %d %q", r.Code, r.Header().Get("Location"))
	}
	return e
}

func otpForm(code string) url.Values { return url.Values{"otp": {code}} }

func TestCode_Page(t *testing.T) {
	t.Parallel()
	e := codeEnv(t)
	if e.cookies[cookieSession] != testSession {
		t.Fatalf("the session of the first step: %q", e.cookies[cookieSession])
	}
	r := e.get(pathCode)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "signin.title", "portal.code.info", "signin.otp.label", "signin.otp.hint", "signin.submit", "portal.code.another", "portal.code.lost")
	for _, want := range []string{
		`action="/sign-in/code"`, `name="otp"`, `inputmode="numeric"`, `autocomplete="one-time-code"`, `maxlength="6"`,
		`name="csrf" value="` + testCSRF + `"`, `name="then" value="sign-in"`, "[contacts from settings]",
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// The account stays closed until the code is right.
	for _, target := range []string{pathHome, pathChange, pathNew} {
		if r := e.get(target); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathCode {
			t.Errorf("%s before the code: %d %q", target, r.Code, r.Header().Get("Location"))
		}
	}
	if r := e.act(pathApp, nil); r.Code != http.StatusSeeOther || e.core.called("totp-start") != 0 {
		t.Errorf("a new secret before the code: %d", r.Code)
	}
	if n := e.core.called("account"); n != 0 {
		t.Errorf("the account was read %d times before the code", n)
	}
}

func TestCode_Flow(t *testing.T) {
	t.Parallel()
	e := codeEnv(t)
	// A wrong code keeps the session of the first step.
	r := e.act(pathCode, otpForm("654321"))
	if r.Code != http.StatusUnauthorized || e.cookies[cookieSession] != testSession {
		t.Fatalf("wrong code: %d, session %q", r.Code, e.cookies[cookieSession])
	}
	e.has(r, "portal.code.invalid", "portal.code.info")
	if strings.Contains(r.body, "654321") {
		t.Error("the page repeats the code")
	}
	// A right code replaces the session.
	r = e.act(pathCode, otpForm(testCode))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Fatalf("right code: %d %q", r.Code, r.Header().Get("Location"))
	}
	if e.cookies[cookieSession] != testSession2 || e.cookies[cookieCSRF] != testCSRF2 {
		t.Errorf("the session was not replaced: %v", e.cookies)
	}
	r = e.get(pathHome)
	if r.Code != http.StatusOK {
		t.Fatalf("account: %d", r.Code)
	}
	e.has(r, "portal.account.app.on")
	e.hasNot(r, "portal.account.app.connect", "portal.account.app.connected")
	if strings.Contains(r.body, `action="/app"`) {
		t.Error("an account with an app offers to connect one")
	}
	// The page of the code has nothing more to ask.
	if r := e.get(pathCode); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("code page after the code: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.act(pathCode, otpForm(testCode)); r.Code != http.StatusSeeOther || e.core.called("code") != 2 {
		t.Errorf("code form after the code: %d, %d calls", r.Code, e.core.called("code"))
	}
}

func TestCode_Malformed(t *testing.T) {
	t.Parallel()
	e := codeEnv(t)
	for _, code := range []string{"", "12345", "1234567", "12345a", "١٢٣٤٥٦", "12 345", strings.Repeat("1", 4096)} {
		r := e.act(pathCode, otpForm(code))
		if r.Code != http.StatusUnauthorized {
			t.Errorf("%q: status %d", code, r.Code)
		}
		e.has(r, "portal.code.invalid")
	}
	if n := e.core.called("code"); n != 0 {
		t.Errorf("the core was asked %d times about codes that cannot be right", n)
	}
	// Spaces around a code a person pasted are not part of it.
	if r := e.act(pathCode, otpForm(" "+testCode+" ")); r.Code != http.StatusSeeOther {
		t.Errorf("a code with spaces around it: %d", r.Code)
	}
}

func TestCode_Refusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, r := range []resp{e.get(pathCode), e.act(pathCode, otpForm(testCode))} {
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
			t.Errorf("without a session: %d %q", r.Code, r.Header().Get("Location"))
		}
	}
	e = codeEnv(t)
	if r := e.act(pathCode, url.Values{"csrf": {"wrong"}, "otp": {testCode}}); r.Code != http.StatusForbidden || e.core.called("code") != 0 {
		t.Fatalf("wrong token: %d", r.Code)
	}
	if r := e.do(http.MethodPost, pathCode, otpForm(testCode)); r.Code != http.StatusForbidden || e.core.called("code") != 0 {
		t.Fatalf("no token: %d", r.Code)
	}
	e.core.failWith("code", core.ErrBusy)
	r := e.act(pathCode, otpForm(testCode))
	if r.Code != http.StatusServiceUnavailable || e.cookies[cookieSession] != testSession {
		t.Fatalf("busy core: %d", r.Code)
	}
	e.has(r, "signin.busy")
	e.core.failWith("code", core.ErrUnavailable)
	if r := e.act(pathCode, otpForm(testCode)); r.Code != http.StatusServiceUnavailable {
		t.Errorf("core down: %d", r.Code)
	}
	// The core ended the session: too many wrong codes, or the password
	// changed meanwhile.
	e.core.failWith("code", core.ErrSession)
	r = e.act(pathCode, otpForm(testCode))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" || e.cookies[cookieSession] != "" {
		t.Errorf("ended session: %d %q", r.Code, r.Header().Get("Location"))
	}
}

func TestCode_AnotherAccount(t *testing.T) {
	t.Parallel()
	e := codeEnv(t)
	r := e.act(pathSignOut, url.Values{"then": {"sign-in"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	if e.cookies[cookieSession] != "" || e.core.signedIn {
		t.Error("the half-open session lives on")
	}
	r = e.get(pathSignIn)
	e.hasNot(r, "signin.notice.out")
}

func changeForm(current, code, password string) url.Values {
	f := passwordForm(password, password)
	f.Set("current", current)
	if code != "" {
		f.Set("otp", code)
	}
	return f
}

func TestChange_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathChange)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "portal.change.title", "portal.change.current", "portal.password.yours", "portal.new.rules", "portal.new.title",
		"portal.new.repeat", "portal.new.submit", "portal.change.after", "portal.back", "portal.new.generator.title")
	for _, want := range []string{
		`action="/password"`, `name="current"`, `autocomplete="current-password"`, `name="new-password"`, `name="repeat-password"`,
		`name="csrf" value="` + testCSRF + `"`, `data-name="` + testUser + `"`, `id="words"`, `href="/"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(r.body, `name="otp"`) {
		t.Error("an account without an app is asked for a code")
	}
	if strings.Contains(r.body, `name="username"`) || strings.Contains(r.body, `name="code"`) {
		t.Error("the page carries fields of a password link")
	}
	// With an authenticator app the page asks for its code too.
	e = codeEnv(t)
	e.act(pathCode, otpForm(testCode))
	r = e.get(pathChange)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) {
		t.Fatalf("with an app: %d", r.Code)
	}
	e.has(r, "signin.otp.label", "signin.otp.hint")
}

func TestChange_Flow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.act(pathChange, changeForm(testPassword, "", newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=saved" {
		t.Fatalf("%d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
	}
	if e.cookies[cookieSession] != "" || e.cookies[cookieCSRF] != "" {
		t.Errorf("the browser keeps the session: %v", e.cookies)
	}
	if e.core.password != newPassword || e.core.signedIn {
		t.Error("the password was not changed or the session lives on")
	}
	r = e.get(pathSignIn + "?notice=saved")
	e.has(r, "portal.signin.saved")
	// The old password no longer signs in; the new one does.
	if r := e.post(pathSignIn, signInForm(testUser, testPassword)); r.Code != http.StatusUnauthorized {
		t.Errorf("old password: %d", r.Code)
	}
	if r := e.post(pathSignIn, signInForm(testUser, newPassword)); r.Code != http.StatusSeeOther {
		t.Errorf("new password: %d", r.Code)
	}
}

func TestChange_WithApp(t *testing.T) {
	t.Parallel()
	e := codeEnv(t)
	e.act(pathCode, otpForm(testCode))
	// A wrong password and a wrong code read the same.
	pages := make([]string, 0, 4)
	for _, form := range []url.Values{
		changeForm("Wrong-Password-000", testCode, newPassword),
		changeForm(testPassword, "654321", newPassword),
		changeForm(testPassword, "", newPassword),
		changeForm(testPassword, "12345", newPassword),
	} {
		r := e.act(pathChange, form)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", r.Code)
		}
		e.has(r, "portal.change.failed.code")
		e.hasNot(r, "portal.change.failed.password")
		for _, secret := range []string{newPassword, testPassword, "Wrong-Password-000", "654321"} {
			if strings.Contains(r.body, secret) {
				t.Errorf("the page holds %q", secret)
			}
		}
		pages = append(pages, r.body)
	}
	for i := 1; i < len(pages); i++ {
		if pages[i] != pages[0] {
			t.Errorf("refusal %d reads differently from the first one", i)
		}
	}
	if n := e.core.called("change-password"); n != 2 {
		t.Errorf("%d calls of the core; a form without a code is not sent", n)
	}
	if e.core.password != testPassword || e.cookies[cookieSession] != testSession2 {
		t.Error("a refused change changed the password or ended the session")
	}
	r := e.act(pathChange, changeForm(testPassword, testCode, newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=saved" || e.core.password != newPassword {
		t.Fatalf("right password and code: %d %q", r.Code, r.Header().Get("Location"))
	}
}

func TestChange_Refusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// The page leads to the sign-in and back (SPEC §31.10); a form sent
	// without a session only to the sign-in.
	for r, want := range map[*resp]string{ptr(e.get(pathChange)): pathSignIn + "?next=password", ptr(e.act(pathChange, changeForm(testPassword, "", newPassword))): pathSignIn} {
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != want {
			t.Errorf("without a session: %d %q, want %q", r.Code, r.Header().Get("Location"), want)
		}
	}
	e.signIn()
	if r := e.act(pathChange, url.Values{"csrf": {"wrong"}, "current": {testPassword}, "new-password": {newPassword}, "repeat-password": {newPassword}}); r.Code != http.StatusForbidden {
		t.Fatalf("wrong token: %d", r.Code)
	}
	// A wrong or missing current password.
	for _, current := range []string{"Wrong-Password-000", "", strings.Repeat("a", maxPassword+1)} {
		r := e.act(pathChange, changeForm(current, "", newPassword))
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("current %q: status %d", current, r.Code)
		}
		e.has(r, "portal.change.failed.password")
		if strings.Contains(r.body, newPassword) {
			t.Error("the page holds the new password")
		}
	}
	if n := e.core.called("change-password"); n != 1 {
		t.Errorf("%d calls of the core", n)
	}
	// The two new passwords differ: nothing is sent.
	f := changeForm(testPassword, "", newPassword)
	f.Set("repeat-password", newPassword+"x")
	r := e.act(pathChange, f)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("change-password") != 1 {
		t.Fatalf("different passwords: %d", r.Code)
	}
	e.has(r, "portal.new.error.mismatch", "portal.change.title")
	// The policy refuses the new password.
	e.core.set(func(f *fakeCore) { f.broken = []string{core.RuleMinLength, core.RuleHistory} })
	r = e.act(pathChange, changeForm(testPassword, "", newPassword))
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("policy: %d", r.Code)
	}
	e.has(r, "portal.new.error.rules", "portal.change.title", "portal.change.current")
	if !regexp.MustCompile(`data-rule="` + core.RuleMinLength + `"[^>]* data-state="bad"`).MatchString(r.body) {
		t.Error("the broken rule is not marked")
	}
	if strings.Contains(r.body, newPassword) || strings.Contains(r.body, testPassword) {
		t.Error("the page holds a password")
	}
	if e.core.password != testPassword || e.cookies[cookieSession] == "" {
		t.Error("a refused change changed the password or ended the session")
	}
	// The core fails or the session ended.
	e.core.set(func(f *fakeCore) { f.broken = nil })
	e.core.failWith("change-password", core.ErrUnavailable)
	if r := e.act(pathChange, changeForm(testPassword, "", newPassword)); r.Code != http.StatusServiceUnavailable || strings.Contains(r.body, newPassword) {
		t.Errorf("core down: %d", r.Code)
	}
	e.core.failWith("change-password", nil)
	e.core.failWith("account", core.ErrUnavailable)
	if r := e.get(pathChange); r.Code != http.StatusServiceUnavailable {
		t.Errorf("account not read: %d", r.Code)
	}
	e.core.failWith("account", nil)
	e.core.set(func(f *fakeCore) { f.signedIn = false })
	r = e.act(pathChange, changeForm(testPassword, "", newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" || e.cookies[cookieSession] != "" {
		t.Errorf("ended session: %d %q", r.Code, r.Header().Get("Location"))
	}
}

func confirmForm(password, code string) url.Values {
	return url.Values{"password": {password}, "otp": {code}}
}

func TestApp_Start(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	e.has(r, "portal.account.app.none", "portal.account.app.connect", "portal.account.password.change")
	if !strings.Contains(r.body, `action="/app"`) || !strings.Contains(r.body, `href="/password"`) {
		t.Fatal("the account page does not lead to the new pages")
	}
	r = e.act(pathApp, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.app.title", "portal.app.step1", "portal.app.step2", "portal.app.step3", "portal.app.qr", "portal.app.open",
		"portal.app.manual", "connect.key.account", "connect.key.secret", "portal.app.once", "portal.password.label",
		"portal.password.yours", "signin.otp.label", "connect.key.submit", "portal.back")
	e.hasNot(r, "portal.app.again", "connect.restart")
	for _, want := range []string{
		`src="data:image/png;base64,`, `href="otpauth://totp/Example%20Org:j.smith?`, "Example Org:j.smith",
		"JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP", `action="/app/confirm"`, `name="password"`, `name="otp"`,
		`autocomplete="current-password"`, `name="csrf" value="` + testCSRF + `"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	size := regexp.MustCompile(`<img class="qr"[^>]* width="(\d+)" height="(\d+)">`).FindStringSubmatch(r.body)
	if size == nil || size[1] != size[2] || size[1] == "0" {
		t.Errorf("the size of the QR code: %v", size)
	}
	// The secret is in the answer of the form alone: the address of the
	// page shows nothing, with or without a waiting secret.
	if r := e.get(pathApp); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("GET: %d %q", r.Code, r.Header().Get("Location"))
	}
	if n := e.core.called("totp-start"); n != 1 {
		t.Errorf("%d secrets were made", n)
	}
}

func TestApp_Confirm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.act(pathApp, nil)
	shown := func(r resp) bool {
		return strings.Contains(r.body, "JBSW") || strings.Contains(r.body, "otpauth:") || strings.Contains(r.body, "data:image")
	}
	cases := []struct {
		name           string
		password, code string
		status         int
		key            string
		calls          int
	}{
		{"wrong password", "Wrong-Password-000", testCode, http.StatusUnauthorized, "portal.app.failed.password", 1},
		{"no password", "", testCode, http.StatusUnauthorized, "portal.app.failed.password", 1},
		{"long password", strings.Repeat("a", maxPassword+1), testCode, http.StatusUnauthorized, "portal.app.failed.password", 1},
		{"wrong code", testPassword, "654321", http.StatusUnauthorized, "portal.app.failed.code", 2},
		{"no code", testPassword, "", http.StatusUnauthorized, "portal.app.failed.code", 2},
		{"letters", testPassword, "abcdef", http.StatusUnauthorized, "portal.app.failed.code", 2},
	}
	for _, tc := range cases {
		r := e.act(pathAppConfirm, confirmForm(tc.password, tc.code))
		if r.Code != tc.status {
			t.Fatalf("%s: status %d", tc.name, r.Code)
		}
		e.has(r, tc.key, "portal.app.again", "connect.restart", "connect.key.submit")
		e.hasNot(r, "portal.app.once", "portal.app.step1")
		if shown(r) {
			t.Errorf("%s: the secret is shown again", tc.name)
		}
		for _, secret := range []string{testPassword, "Wrong-Password-000", "654321"} {
			if strings.Contains(r.body, secret) {
				t.Errorf("%s: the page holds %q", tc.name, secret)
			}
		}
		if n := e.core.called("totp-confirm"); n != tc.calls {
			t.Errorf("%s: %d calls of the core", tc.name, n)
		}
	}
	if e.core.account.TOTP {
		t.Fatal("a refused form connected the app")
	}
	r := e.act(pathAppConfirm, confirmForm(testPassword, testCode))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=connected" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	if e.cookies[cookieSession] != testSession {
		t.Error("the session ended")
	}
	r = e.get(pathHome + "?notice=connected")
	e.has(r, "portal.account.app.connected", "portal.account.app.on")
	e.hasNot(r, "portal.account.app.connect")
	if shown(r) {
		t.Error("the account page shows the secret")
	}
	// A repeated form, a second tab: the app is connected already.
	if r := e.act(pathAppConfirm, confirmForm(testPassword, testCode)); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("repeated form: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.act(pathApp, nil); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome || shown(r) {
		t.Errorf("a new secret for a connected account: %d %q", r.Code, r.Header().Get("Location"))
	}
}

func TestApp_Refusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, r := range []resp{e.get(pathApp), e.act(pathApp, nil), e.act(pathAppConfirm, confirmForm(testPassword, testCode))} {
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn && r.Header().Get("Location") != pathHome {
			t.Errorf("without a session: %d %q", r.Code, r.Header().Get("Location"))
		}
	}
	if n := e.core.called("totp-start") + e.core.called("totp-confirm"); n != 0 {
		t.Fatalf("the core was asked %d times without a session", n)
	}
	e.signIn()
	for _, target := range []string{pathApp, pathAppConfirm} {
		if r := e.act(target, url.Values{"csrf": {"wrong"}, "password": {testPassword}, "otp": {testCode}}); r.Code != http.StatusForbidden {
			t.Errorf("%s with a wrong token: %d", target, r.Code)
		}
		if r := e.do(http.MethodPost, target, confirmForm(testPassword, testCode)); r.Code != http.StatusForbidden {
			t.Errorf("%s without a token: %d", target, r.Code)
		}
	}
	if n := e.core.called("totp-start") + e.core.called("totp-confirm"); n != 0 {
		t.Fatalf("the core was asked %d times by forms without the token", n)
	}
	// No secret waits: the time ran out, or the form came first.
	r := e.act(pathAppConfirm, confirmForm(testPassword, testCode))
	if r.Code != http.StatusConflict {
		t.Fatalf("no waiting secret: %d", r.Code)
	}
	e.has(r, "portal.app.failed.expired", "connect.restart")
	// The core gives something that is not a secret.
	for _, en := range []core.Enrolment{
		{Account: testUser, Secret: testKey, URI: "https://example.org/?secret=" + testKey},
		{Account: testUser, URI: testKeyURI},
		{Account: testUser, Secret: testKey, URI: "otpauth://totp/" + strings.Repeat("a", 600)},
	} {
		e.core.set(func(f *fakeCore) { f.enrolment = &en })
		if r := e.act(pathApp, nil); r.Code != http.StatusInternalServerError || strings.Contains(r.body, testKey) {
			t.Errorf("unusable secret %q: %d", en.URI[:20], r.Code)
		}
	}
	e.core.set(func(f *fakeCore) { f.enrolment = nil })
	for call, target := range map[string]string{"totp-start": pathApp, "totp-confirm": pathAppConfirm} {
		e.core.failWith(call, core.ErrUnavailable)
		if r := e.act(target, confirmForm(testPassword, testCode)); r.Code != http.StatusServiceUnavailable {
			t.Errorf("%s with the core down: %d", target, r.Code)
		}
		e.core.failWith(call, core.ErrSession)
		r := e.act(target, confirmForm(testPassword, testCode))
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" {
			t.Errorf("%s with an ended session: %d %q", target, r.Code, r.Header().Get("Location"))
		}
		e.core.failWith(call, nil)
		e.signIn()
	}
}

// TestSecondStep_NoSecretsInLogs: the pages of the second factor write
// no password, code, key or session into the log.
func TestSecondStep_NoSecretsInLogs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, call := range []string{"", "code", "change-password", "totp-start", "totp-confirm", "account", "session"} {
		for _, err := range []error{core.ErrUnavailable, coreError(http.StatusInternalServerError, "internal"), core.ErrBusy} {
			e.core.set(func(f *fakeCore) { f.password, f.step, f.account.TOTP, f.pending = testPassword, "", false, false })
			e.post(pathSignIn, signInForm(testUser, testPassword))
			if call != "" {
				e.core.failWith(call, err)
			}
			e.act(pathApp, nil)
			e.act(pathAppConfirm, confirmForm("Wrong-Password-000", "654321"))
			e.act(pathAppConfirm, confirmForm(testPassword, testCode))
			e.act(pathSignOut, nil)
			e.post(pathSignIn, signInForm(testUser, testPassword))
			e.act(pathCode, otpForm("654321"))
			e.act(pathCode, otpForm(testCode))
			e.get(pathChange)
			e.act(pathChange, changeForm("Wrong-Password-000", "654321", newPassword))
			e.act(pathChange, changeForm(testPassword, testCode, newPassword))
			e.act(pathSignOut, nil)
			if call != "" {
				e.core.failWith(call, nil)
			}
		}
	}
	logs := e.logs.String()
	if !strings.Contains(logs, "the core did not serve a call") {
		t.Fatalf("the flows were not logged:\n%s", logs)
	}
	for name, secret := range map[string]string{
		"password": testPassword, "new password": newPassword, "wrong password": "Wrong-Password-000", "code": testCode,
		"wrong code": "654321", "key": testKey, "key in groups": "JBSW Y3DP", "address of the key": "otpauth",
		"session": testSession, "session token": testCSRF, "second session": testSession2, "second token": testCSRF2,
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds the %s", name)
		}
	}
}
