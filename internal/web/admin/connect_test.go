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

func TestConnect_Flow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathConnect)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "connect.title", "connect.lead", "connect.link.label", "connect.submit", "connect.back")
	if strings.Contains(r.body, `name="password"`) {
		t.Error("the page asks for a password")
	}

	r = e.post(pathConnect, connectForm(" "+testUser+" ", " "+testLink+" "))
	if r.Code != http.StatusOK {
		t.Fatalf("start: %d", r.Code)
	}
	e.has(r, "connect.key.title", "connect.key.step1", "connect.key.step2", "connect.key.once", "connect.key.qr", "connect.key.submit")
	// The QR code is an image inside the page, with its size.
	qr := regexp.MustCompile(`<img class="qr" src="data:image/png;base64,[A-Za-z0-9/=&#;]+" alt="[^"]+" width="(\d+)" height="(\d+)">`).FindStringSubmatch(r.body)
	if qr == nil || qr[1] != qr[2] || qr[1] == "0" {
		t.Fatalf("the QR code: %v", qr)
	}
	// The key is shown in groups of four, with the account name, and
	// nowhere else on the page (no address of the key, no copy).
	if !strings.Contains(r.body, "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP") || !strings.Contains(r.body, `<span class="secret mono">`+testUser+`</span>`) {
		t.Fatal("the key or the account name is not shown")
	}
	if strings.Contains(r.body, testSecret) || strings.Contains(r.body, "otpauth:") {
		t.Error("the key is on the page in another form")
	}
	if !strings.Contains(r.body, `name="link" value="`+testLink+`"`) || !strings.Contains(r.body, `name="username" value="`+testUser+`"`) {
		t.Error("the second step lost the name or the link")
	}
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Error("the page with the key may be stored")
	}
	webtest.CheckNoInline(t, "key", r.body)
	if strings.Contains(r.body, "aria-invalid") {
		t.Error("a field is marked as wrong before anything was refused")
	}
	if call, who := e.core.lastCall(); call != "enroll-start "+testUser || who.Session != "" || who.Addr.String() != "203.0.113.7" {
		t.Fatalf("call %q %+v", call, who)
	}

	// A wrong code: the form again, without the key.
	form := connectForm(testUser, testLink)
	form.Set("otp", "000000")
	r = e.post(pathConfirm, form)
	if r.Code != http.StatusForbidden {
		t.Fatalf("wrong code: %d", r.Code)
	}
	e.has(r, "connect.code_invalid", "connect.restart")
	e.hasNot(r, "connect.key.once", "connect.key.qr")
	if strings.Contains(r.body, "JBSW") || strings.Contains(r.body, "data:image") || !strings.Contains(r.body, `name="link" value="`+testLink+`"`) {
		t.Error("the key is shown again, or the link is lost")
	}
	// The refused code is tied to its field for a screen reader.
	if !strings.Contains(r.body, `aria-invalid="true" aria-describedby="c-hint alert" autofocus`) || !strings.Contains(r.body, `id="alert" role="alert"`) {
		t.Error("the refused code is not tied to its field")
	}

	form.Set("otp", " "+testCode+" ")
	r = e.post(pathConfirm, form)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=connected" {
		t.Fatalf("confirm: %d %q", r.Code, r.Header().Get("Location"))
	}
	if !e.core.enrolled || e.cookies[cookieSession] != "" {
		t.Fatal("2FA is not connected, or the connection signed the browser in")
	}
}

// TestConnect_RefusalsLookTheSame: an unknown name, a wrong code of the
// link and a used link read the same (SPEC §18.5).
// TestConnect_WithoutQR: an address of the key that cannot be drawn does
// not stop the connection: the key as text is shown, the code is not.
func TestConnect_WithoutQR(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"-", "https://example.org/?secret=" + testSecret, "otpauth://totp/" + strings.Repeat("a", 600)} {
		e := newEnv(t)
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
	for _, target := range []string{pathConnect, pathConfirm} {
		form := connectForm(testUser, testLink)
		form.Set("csrf", "x")
		form.Set("otp", testCode)
		r := e.do(http.MethodPost, target, form)
		if r.Code != http.StatusForbidden || e.core.called("enroll") != 0 {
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
		for _, step := range []struct{ target, call string }{{pathConnect, "enroll-start"}, {pathConfirm, "enroll-confirm"}} {
			e := newEnv(t)
			e.get(pathConnect)
			e.core.failWith(step.call, tc.err)
			form := connectForm(testUser, testLink)
			form.Set("otp", testCode)
			r := e.post(step.target, form)
			if r.Code != tc.want {
				t.Errorf("%s %s: %d", name, step.target, r.Code)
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
