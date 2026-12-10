package portal

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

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
	reMenuPanel = regexp.MustCompile(`(?s)<form class="menu-panel".*?</form>`)
	reTitle     = regexp.MustCompile(`(?s)<title>.*?</title>`)
)

// pageText is the visible text of a page as a mockup draws it: without
// the title of the document (a mockup has its own) and, unless the
// mockup shows the menu open, without the choices of the menu.
func pageText(page string, menuOpen bool) []string {
	page = reTitle.ReplaceAllString(page, "")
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
	// The copy of the directory holds no display names: the page shows
	// the account name alone. The change of the password and the
	// connection of an authenticator app are not built yet.
	accountMockup = texts{
		"en": {"Jane Smith · j.smith", "Change the password", "Connect the app"},
		"uk": {"Jane Smith · j.smith", "Змінити пароль", "Підключити застосунок"},
	}
	accountOnly = texts{"en": {"j.smith"}, "uk": {"j.smith"}}
)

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
		{mockup: "portal-sign-in-transition.html", open: func(e *env) resp {
			e.core.info.Transition = true
			return e.get(pathSignIn)
		}},
		{mockup: "portal-set-password.html", open: func(e *env) resp { return e.get(pathLink) }, onlyPage: linkMark},
		{mockup: "portal-set-password-from-link.html", open: func(e *env) resp { return e.get(pathLink) }},
		{mockup: "portal-new-password.html", open: func(e *env) resp {
			return e.post(pathLink, linkForm(testUser, testLink))
		}, onlyPage: generated},
		{mockup: "portal-account.html", open: func(e *env) resp {
			e.signIn()
			return e.get(pathHome)
		}, onlyMockup: accountMockup, onlyPage: accountOnly},
		{mockup: "portal-account-menu.html", open: func(e *env) resp {
			e.signIn()
			return e.get(pathHome)
		}, menuOpen: true, onlyMockup: accountMockup, onlyPage: accountOnly},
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
			if r.Code != http.StatusOK && r.Code != http.StatusUnauthorized {
				t.Fatalf("%s: status %d", name, r.Code)
			}
			webtest.CheckNoInline(t, name, r.body)
			sameText(t, name, pageText(r.body, tc.menuOpen), mockupText(t, lang, tc.mockup), tc.onlyMockup[lang], tc.onlyPage[lang])
		}
	}
}
