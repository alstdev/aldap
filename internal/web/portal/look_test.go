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
	for _, style := range core.PageStyles {
		for _, color := range core.PageColors {
			for _, background := range core.PageBackgrounds {
				if color != "copper" && background != "deep" {
					continue
				}
				e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = style, color, background })
				if got, want := tag(pathSignIn), bodyTag("portal look sign-in", style, color, background); got != want {
					t.Fatalf("%s, want %s", got, want)
				}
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

// reOneTime is what differs between two answers of the same page.
var reOneTime = regexp.MustCompile(`(name="(?:csrf|challenge)" value=)"[^"]*"`)

// TestLook_OneMarkup is TESTING.md 421: a page is the same in both styles
// except the attribute of the style, so that a style is rules of the
// style sheet only and changes with the next answer.
func TestLook_OneMarkup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		pages := 0
		same := func(e *env, paths ...string) {
			t.Helper()
			for _, path := range paths {
				var body [2]string
				for i, style := range core.PageStyles {
					e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = style, "pine", "deep" })
					r := e.get(path)
					tag := reBody.FindString(r.body)
					if r.Code != http.StatusOK || strings.Count(tag, `data-style="`+style+`" data-color="pine" data-background="deep"`) != 1 {
						t.Fatalf("%s, %s, %s: %d, %s", lang, path, style, r.Code, tag)
					}
					body[i] = reOneTime.ReplaceAllString(strings.Replace(r.body, `data-style="`+style+`"`, "", 1), "$1")
				}
				if body[0] != body[1] {
					t.Errorf("%s: %s differs in the styles:\n%s\n%s", lang, path, body[0], body[1])
				}
				pages++
			}
		}
		same(noticeEnv(t, lang), pathSignIn)
		same(readEnv(t, lang), pathNotice)
		e := newEnv(t)
		e.lang = langHeader[lang]
		same(e, pathSignIn, pathLink, pathAppLink)
		e.core.account.TOTP = true
		e.post(pathSignIn, signInForm(testUser, testPassword))
		same(e, pathCode)
		e.act(pathCode, otpForm(testCode))
		withApps(e)
		ownEntry(e)
		same(e, pathHome, pathChange, pathDetails, pathKeyNew, pathAppPasswordNew+"?profile=chat", pathAppPasswordNew+"?profile=mail", pathAppPasswordRevoke+"?profile=chat")
		withRequests(e, requestOne, requestTwo)
		same(e, pathApprove)
		if pages != 14 {
			t.Errorf("%d pages", pages)
		}
	}
}
