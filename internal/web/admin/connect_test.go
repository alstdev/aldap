package admin

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

func connectForm(username, link string) url.Values {
	return url.Values{"username": {username}, "link": {link}}
}

// Example console passwords of the tests (never real credentials).
const (
	consoleNew   = "admin panel password of j.smith 2026"
	consoleShort = "short console"
	consoleOther = "another admin panel password 2027"
)

func linkPasswordForm(password, repeat string) url.Values {
	form := connectForm(testUser, testLink)
	form.Set("password", password)
	form.Set("repeat", repeat)
	form.Set("account", testUser)
	form.Set("min_length", "16")
	return form
}

// TestConnect_Flow: in vault and standalone a console link sets the
// console password first, then connects the authenticator app.
func TestConnect_Flow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathConnect)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "connect.console.title", "connect.console.lead", "connect.link.label", "connect.link.hint", "connect.submit", "connect.to_signin")
	e.hasNot(r, "connect.title", "connect.lead")
	if strings.Contains(r.body, `name="password"`) || !strings.Contains(r.body, `data-link-code=""`) {
		t.Error("the page asks for a password, or does not take the code from the address")
	}

	r = e.post(pathConnect, connectForm(" "+testUser+" ", " "+testLink+" "))
	if r.Code != http.StatusOK {
		t.Fatalf("start: %d", r.Code)
	}
	e.has(r, "connect.step.first", "connect.password.title", "connect.password.account", "connect.password.rule.work",
		"connect.password.rule.history", "connect.password.new", "connect.password.repeat", "connect.submit")
	for _, want := range []string{"At least 16 characters", `<span class="mono">` + testUser + `</span>`, `action="/connect/password"`,
		`name="link" value="` + testLink + `"`, `name="username" value="` + testUser + `"`, `name="min_length" value="16"`, `autocomplete="new-password"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page of the admin panel password lacks %q", want)
		}
	}
	if strings.Contains(r.body, `name="otp"`) || strings.Contains(r.body, "with_code") {
		t.Error("the page asks for a code before an app is connected")
	}
	if call, who := e.core.lastCall(); call != "link-check "+testUser || who.Session != "" || who.Addr.String() != "203.0.113.7" {
		t.Fatalf("call %q %+v", call, who)
	}

	// Refusals keep the page and say what to change.
	for _, tc := range []struct {
		name, password, repeat string
		status                 int
		key, text              string
	}{
		{"empty", "", "", http.StatusBadRequest, "connect.password.error.empty", ""},
		{"mismatch", consoleNew, consoleNew + "x", http.StatusBadRequest, "connect.password.error.mismatch", ""},
		{"short", consoleShort, consoleShort, http.StatusBadRequest, "", "The password is too short: use at least 16 characters."},
		{"work password", testPassword + " work", testPassword + " work", http.StatusBadRequest, "connect.password.error.other_password", ""},
		{"application password", testPassword + " mail", testPassword + " mail", http.StatusBadRequest, "connect.password.error.app_password", ""},
		{"huge", strings.Repeat("a", 1025), strings.Repeat("a", 1025), http.StatusBadRequest, "connect.password.error.rules", ""},
	} {
		r := e.post(pathLinkPass, linkPasswordForm(tc.password, tc.repeat))
		if r.Code != tc.status {
			t.Errorf("%s: %d", tc.name, r.Code)
		}
		if tc.key != "" {
			e.has(r, tc.key)
		}
		if tc.text != "" && !strings.Contains(r.body, tc.text) {
			t.Errorf("%s: the page lacks %q", tc.name, tc.text)
		}
		if !strings.Contains(r.body, `aria-invalid="true" aria-describedby="alert" autofocus`) || !strings.Contains(r.body, "At least 16 characters") {
			t.Errorf("%s: the refused password is not marked, or the rules are lost", tc.name)
		}
		if strings.Contains(r.body, `value="`+tc.password+`"`) && tc.password != "" {
			t.Errorf("%s: the page repeats the password", tc.name)
		}
	}
	if e.core.consolePassword != "" {
		t.Fatal("a refused password was kept")
	}

	r = e.post(pathLinkPass, linkPasswordForm(consoleNew, consoleNew))
	if r.Code != http.StatusOK || e.core.consolePassword != consoleNew {
		t.Fatalf("password step: %d", r.Code)
	}
	e.has(r, "connect.step.second", "connect.key.title", "connect.key.lead", "connect.key.scan", "connect.key.qr", "connect.key.copy",
		"connect.key.code", "connect.key.digits", "connect.key.finish")
	// The QR code is an image inside the page, with its size.
	qr := regexp.MustCompile(`<img class="qr" src="data:image/png;base64,[A-Za-z0-9/=&#;]+" alt="[^"]+" width="(\d+)" height="(\d+)">`).FindStringSubmatch(r.body)
	if qr == nil || qr[1] != qr[2] || qr[1] == "0" {
		t.Fatalf("the QR code: %v", qr)
	}
	// The key is shown in groups of four, and in no other form.
	if !strings.Contains(r.body, `<span class="secret mono" id="key">JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP</span>`) {
		t.Fatal("the key is not shown")
	}
	if strings.Contains(r.body, testSecret) || strings.Contains(r.body, "otpauth:") || strings.Contains(r.body, consoleNew) {
		t.Error("the key is on the page in another form, or the password is")
	}
	if !strings.Contains(r.body, `name="link" value="`+testLink+`"`) || !strings.Contains(r.body, `name="step" value="2"`) {
		t.Error("the step of the app lost the link or its number")
	}
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Error("the page with the key may be stored")
	}
	webtest.CheckNoInline(t, "key", r.body)

	// A wrong code: the form again, without the key.
	form := connectForm(testUser, testLink)
	form.Set("step", "2")
	form.Set("otp", "000000")
	r = e.post(pathConfirm, form)
	if r.Code != http.StatusForbidden {
		t.Fatalf("wrong code: %d", r.Code)
	}
	e.has(r, "connect.code_invalid", "connect.step.second")
	e.hasNot(r, "connect.key.scan", "connect.key.qr")
	if strings.Contains(r.body, "JBSW") || strings.Contains(r.body, "data:image") || !strings.Contains(r.body, `name="link" value="`+testLink+`"`) {
		t.Error("the key is shown again, or the link is lost")
	}
	// The refused code is tied to its field for a screen reader.
	if !strings.Contains(r.body, `aria-invalid="true" aria-describedby="c-hint alert" autofocus`) || !strings.Contains(r.body, `id="alert" role="alert"`) {
		t.Error("the refused code is not tied to its field")
	}

	form.Set("otp", " "+testCode+" ")
	r = e.post(pathConfirm, form)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=link-done" {
		t.Fatalf("confirm: %d %q", r.Code, r.Header().Get("Location"))
	}
	if !e.core.enrolled || e.cookies[cookieSession] != "" {
		t.Fatal("2FA is not connected, or the connection signed the browser in")
	}
	e.has(e.get("/sign-in?notice=link-done"), "signin.notice.link_done")
}

// TestConnect_LinkedApp: with an app connected with a link, the link
// asks for the new console password and a code of that app, in one step.
func TestConnect_LinkedApp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.enrolled = true
	e.get(pathConnect)
	r := e.post(pathConnect, connectForm(testUser, testLink))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="with_code" value="1"`) || !strings.Contains(r.body, `name="otp"`) {
		t.Fatalf("one step with a code: %d", r.Code)
	}
	e.has(r, "connect.password.save", "signin.otp.label")
	e.hasNot(r, "connect.step.first")
	form := linkPasswordForm(consoleNew, consoleNew)
	form.Set("with_code", "1")
	form.Set("otp", "000000")
	r = e.post(pathLinkPass, form)
	if r.Code != http.StatusForbidden || e.core.consolePassword != "" || !strings.Contains(r.body, `name="otp"`) {
		t.Fatalf("wrong code: %d", r.Code)
	}
	e.has(r, "connect.password.error.code")
	form.Set("otp", testCode)
	r = e.post(pathLinkPass, form)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=link-done" || e.core.consolePassword != consoleNew {
		t.Fatalf("right code: %d %q", r.Code, r.Header().Get("Location"))
	}
	if e.core.called("link-app") != 0 {
		t.Error("the link asked for a new app")
	}
}

// TestConnect_Proxy: in proxy a console link connects the app alone; the
// step of the password does not exist.
func TestConnect_Proxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.mode = core.ModeProxy
	r := e.get(pathConnect)
	e.has(r, "connect.title", "connect.lead")
	e.hasNot(r, "connect.console.title")
	r = e.post(pathConnect, connectForm(testUser, testLink))
	if r.Code != http.StatusOK || strings.Contains(r.body, `name="step"`) {
		t.Fatalf("start: %d", r.Code)
	}
	e.has(r, "connect.key.title", "connect.key.scan")
	e.hasNot(r, "connect.step.second", "connect.key.lead", "connect.password.title")
	// A password step sent by hand: the link starts again.
	r = e.post(pathLinkPass, linkPasswordForm(consoleNew, consoleNew))
	if r.Code != http.StatusConflict || strings.Contains(r.body, testLink) {
		t.Fatalf("password step in proxy: %d", r.Code)
	}
	e.has(r, "connect.again", "connect.link.label")
	form := connectForm(testUser, testLink)
	form.Set("otp", testCode)
	r = e.post(pathConfirm, form)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=connected" {
		t.Fatalf("confirm: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestConnect_AppBeforePassword: the step of the app sent before the
// console password is refused by the core; the link starts again.
func TestConnect_AppBeforePassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathConnect)
	e.core.failWith("link-app-confirm", coreError(http.StatusConflict, "link_step"))
	form := connectForm(testUser, testLink)
	form.Set("otp", testCode)
	r := e.post(pathConfirm, form)
	if r.Code != http.StatusConflict || e.core.enrolled {
		t.Fatalf("confirm first: %d", r.Code)
	}
	e.has(r, "connect.again")
}

// TestConnect_RefusalsLookTheSame: an unknown name, a wrong code of the
// link and a used link read the same (SPEC §18.5).
// TestConnect_WithoutQR: an address of the key that cannot be drawn does
// not stop the connection: the key as text is shown, the code is not.
func TestConnect_WithoutQR(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"-", "https://example.org/?secret=" + testSecret, "otpauth://totp/" + strings.Repeat("a", 600)} {
		e := newEnv(t)
		e.core.mode = core.ModeProxy
		e.core.enrollURI = uri
		e.get(pathConnect)
		r := e.post(pathConnect, connectForm(testUser, testLink))
		if r.Code != http.StatusOK || !strings.Contains(r.body, "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP") {
			t.Fatalf("%.30q: status %d, no key", uri, r.Code)
		}
		if strings.Contains(r.body, "<img") || strings.Contains(r.body, "example.org/?secret") {
			t.Errorf("%.30q: the page shows an image or the address", uri)
		}
		if logs := e.logs.String(); !strings.Contains(logs, "QR code of a 2FA secret not drawn") || strings.Contains(logs, testSecret) {
			t.Errorf("%.30q: the log: %s", uri, logs)
		}
	}
}

func TestConnect_RefusalsLookTheSame(t *testing.T) {
	t.Parallel()
	var first string
	for name, form := range map[string]url.Values{
		"wrong link":   connectForm(testUser, "0000-0000-0000"),
		"unknown name": connectForm("nobody", testLink),
		"no link":      connectForm(testUser, ""),
		"no name":      connectForm("", testLink),
		"long link":    connectForm(testUser, strings.Repeat("7", 129)),
	} {
		e := newEnv(t)
		e.get(pathConnect)
		r := e.post(pathConnect, form)
		if r.Code != http.StatusForbidden {
			t.Errorf("%s: %d", name, r.Code)
		}
		e.has(r, "connect.invalid")
		if strings.Contains(r.body, testLink) || strings.Contains(r.body, "0000-0000-0000") {
			t.Errorf("%s: the page repeats the code of the link", name)
		}
		body := strings.ReplaceAll(r.body, e.cookies[cookieForm], "TOKEN")
		body = strings.ReplaceAll(body, `value="`+form.Get("username")+`"`, `value=""`)
		if first == "" {
			first = body
		} else if body != first {
			t.Errorf("%s: another page", name)
		}
	}
	// The second step with a link that stopped working goes back to the
	// first page.
	e := newEnv(t)
	e.get(pathConnect)
	form := connectForm(testUser, "0000-0000-0000")
	form.Set("otp", testCode)
	r := e.post(pathConfirm, form)
	if r.Code != http.StatusForbidden {
		t.Fatalf("confirm with a wrong link: %d", r.Code)
	}
	e.has(r, "connect.invalid", "connect.link.label")
}

func TestConnect_FormTokenAndCore(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathConnect)
	for _, target := range []string{pathConnect, pathLinkPass, pathConfirm} {
		form := linkPasswordForm(consoleNew, consoleNew)
		form.Set("csrf", "x")
		form.Set("otp", testCode)
		r := e.do(http.MethodPost, target, form)
		if r.Code != http.StatusForbidden || e.core.called("link") != 0 {
			t.Fatalf("%s without the token: %d", target, r.Code)
		}
		e.has(r, "error.form")
	}
	for name, tc := range map[string]struct {
		err  error
		want int
		key  string
	}{
		"busy":      {coreError(503, "busy"), http.StatusServiceUnavailable, "signin.busy"},
		"core down": {core.ErrUnavailable, http.StatusServiceUnavailable, "error.unavailable"},
	} {
		for _, step := range []struct{ target, call string }{{pathConnect, "link-check"}, {pathLinkPass, "link-password"}, {pathLinkPass, "link-app-start"}, {pathConfirm, "link-app-confirm"}} {
			e := newEnv(t)
			e.get(pathConnect)
			e.core.failWith(step.call, tc.err)
			form := linkPasswordForm(consoleNew, consoleNew)
			form.Set("otp", testCode)
			r := e.post(step.target, form)
			if r.Code != tc.want {
				t.Errorf("%s %s (%s): %d", name, step.target, step.call, r.Code)
			}
			e.has(r, tc.key)
			if strings.Contains(r.body, testLink) {
				t.Errorf("%s %s: the page repeats the code of the link", name, step.target)
			}
		}
	}
}

func TestGroupKey(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"": "", "ABC": "ABC", "ABCD": "ABCD", "ABCDE": "ABCD E", "ABCDEFGH": "ABCD EFGH"} {
		if got := groupKey(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
