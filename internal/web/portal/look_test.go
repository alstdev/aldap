package portal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

var reBody = regexp.MustCompile(`<body[^>]*>`)

// bodyTag is the opening tag of a page with the attributes of a look.
func bodyTag(class, style, color, background string) string {
	return `<body class="` + class + `" data-style="` + style + `" data-color="` + color + `" data-background="` + background + `">`
}

// TestLook_Attributes is TESTING.md 406: every page carries the look the
// core sent, from the closed lists only; what the core does not send, or
// a value the page does not know, is the default one.
func TestLook_Attributes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tag := func(path string) string { return reBody.FindString(e.get(path).body) }
	if got, want := tag(pathSignIn), bodyTag("portal look sign-in", "plain", "blue", "soft"); got != want {
		t.Errorf("a core without the keys: %s, want %s", got, want)
	}
	for _, color := range core.PageColors {
		for _, background := range core.PageBackgrounds {
			if color != "copper" && background != "deep" {
				continue
			}
			e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = "plain", color, background })
			if got, want := tag(pathSignIn), bodyTag("portal look sign-in", "plain", color, background); got != want {
				t.Fatalf("%s, want %s", got, want)
			}
		}
	}
	e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = "round", `red"><b>`, "url(x)" })
	if got, want := tag(pathSignIn), bodyTag("portal look sign-in", "plain", "blue", "soft"); got != want {
		t.Errorf("unknown values: %s, want %s", got, want)
	}

	// Every page has the look, also the ones that say what went wrong; the
	// strap belongs to the steps of the sign-in.
	e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = "plain", "plum", "halo" })
	page := bodyTag("portal look", "plain", "plum", "halo")
	for _, path := range []string{pathLink, "/nothing"} {
		if got := tag(path); got != page {
			t.Errorf("%s: %s, want %s", path, got, page)
		}
	}
	e.core.account.TOTP = true
	e.post(pathSignIn, signInForm(testUser, testPassword))
	if got, want := tag(pathCode), bodyTag("portal look sign-in", "plain", "plum", "halo"); got != want {
		t.Errorf("the code: %s, want %s", got, want)
	}
	e.act(pathCode, otpForm(testCode))
	for _, path := range []string{pathHome, pathChange} {
		if got := tag(path); got != page {
			t.Errorf("%s: %s, want %s", path, got, page)
		}
	}
	fresh := newEnv(t)
	fresh.core.failWith("info", core.ErrUnavailable)
	if got := reBody.FindString(fresh.get(pathSignIn).body); got != bodyTag("portal look sign-in", "plain", "blue", "soft") {
		t.Errorf("while the core does not answer: %s", got)
	}
}

// TestLook_NotFromBrowser: nothing the browser sends chooses the look
// (SPEC §40.2).
func TestLook_NotFromBrowser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		testOrigin+pathSignIn+"?style=glass&color=copper&background=deep&data-color=copper", nil)
	r.RemoteAddr = "203.0.113.7:40000"
	for _, name := range []string{"style", "color", "background", "look", "__Host-color", "__Host-background"} {
		r.AddCookie(&http.Cookie{Name: name, Value: "copper"})
		r.Header.Set("X-"+strings.Trim(name, "_"), "copper")
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	if got, want := reBody.FindString(w.Body.String()), bodyTag("portal look sign-in", "plain", "blue", "soft"); w.Code != http.StatusOK || got != want {
		t.Errorf("%d: %s, want %s", w.Code, got, want)
	}
	if strings.Contains(w.Body.String(), "copper") {
		t.Error("a value of the browser is on the page")
	}
}
