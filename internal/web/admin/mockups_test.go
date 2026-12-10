package admin

import (
	"os"
	"regexp"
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
// the texts listed: onlyMockup is what the page does not show yet,
// onlyPage what the page adds.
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

// TestSignIn_MatchesMockups compares the three sign-in pages with their
// mockups, text by text, in both languages (SPEC §21.2).
func TestSignIn_MatchesMockups(t *testing.T) {
	t.Parallel()
	cases := []struct {
		mockup, mode, target string
	}{
		{"admin-sign-in-vault.html", core.ModeVault, "/sign-in"},
		{"admin-sign-in-proxy.html", core.ModeProxy, "/sign-in"},
		{"admin-sign-in-emergency.html", core.ModeVault, "/sign-in?account=emergency"},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			e := newEnv(t)
			e.core.mode, e.lang = tc.mode, langHeader[lang]
			r := e.get(tc.target)
			if r.Code != 200 {
				t.Fatalf("%s %s: status %d", lang, tc.mockup, r.Code)
			}
			webtest.CheckNoInline(t, lang+"/"+tc.mockup, r.body)
			sameText(t, lang+"/"+tc.mockup, pageText(r.body, false), mockupText(t, lang, tc.mockup), nil, nil)
		}
	}
}

// Differences between the overview and its mockup. notBuilt lists the
// texts of the mockup that belong to pages and actions the panel does not
// have yet; added lists what the page shows beyond the mockup: the two
// columns SPEC §21.3 asks for in the table of applications.
var overviewDiff = map[string]struct{ notBuilt, added []string }{
	"en": {
		notBuilt: []string{
			"Users", "Locks", "Events", "Applications", "Administrators", "Settings", // main menu
			"Review the changes", "All blocks", "All events",
			"Password spraying suspected: 14 accounts from one address",
		},
		added: []string{"Skip to content", "Transition period", "No password", "Until 9 Jan 2027", "146", "Ended", "0", "—", "—", "Attack suspected"},
	},
	"uk": {
		notBuilt: []string{
			"Користувачі", "Блокування", "Події", "Застосунки", "Адміністратори", "Налаштування",
			"Переглянути зміни", "Усі блокування", "Усі події",
			"Підозра на перебір паролів: 14 облікових записів з однієї адреси",
		},
		added: []string{"Перейти до вмісту", "Перехідний період", "Без пароля", "До 9 січ. 2027", "146", "Завершено", "0", "—", "—", "Підозра на атаку"},
	},
}

// heldOverview signs in and returns the overview of the mockup: one
// update of the directory copy is on hold.
func heldOverview(t *testing.T, lang string) (*env, resp) {
	t.Helper()
	e := newEnv(t)
	e.lang = langHeader[lang]
	e.core.overview.Replicas[0].Held = true
	e.core.held["chat"] = core.HeldSnapshot{Profile: "chat", ID: "h1", Before: 1248, After: 936, Lost: 312, Percent: 25}
	e.signIn()
	r := e.get("/")
	if r.Code != 200 {
		t.Fatalf("%s: status %d", lang, r.Code)
	}
	return e, r
}

// TestOverview_MatchesMockup compares the overview with its mockup, with
// the menu closed and open, in both languages.
func TestOverview_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		_, r := heldOverview(t, lang)
		webtest.CheckNoInline(t, lang+"/overview", r.body)
		d := overviewDiff[lang]
		sameText(t, lang+"/admin-overview.html", pageText(r.body, false), mockupText(t, lang, "admin-overview.html"), d.notBuilt, d.added)
		sameText(t, lang+"/admin-overview-menu.html", pageText(r.body, true), mockupText(t, lang, "admin-overview-menu.html"), d.notBuilt, d.added)
	}
}
