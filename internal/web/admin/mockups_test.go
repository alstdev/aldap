package admin

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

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
		{"admin-sign-in.html", core.ModeVault, "/sign-in"},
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
		notBuilt: nil,
		added:    []string{"Skip to content", "Transition period", "No password", "Until 9 Jan 2027", "146", "Ended", "0", "—", "—"},
	},
	"uk": {
		notBuilt: nil,
		added:    []string{"Перейти до вмісту", "Перехідний період", "Без пароля", "До 9 січ. 2027", "146", "Завершено", "0", "—", "—"},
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

// usersDiff lists how the list of users differs from its mockup. The
// directory copy holds no display names (docs/DECISIONS.md), so a row
// has the account name and the UPN where the mockup has a display name
// and the account name.
var usersDiff = map[string]struct{ mockup, page []string }{
	"en": {
		mockup: []string{"Jane Smithj.smith", "Olena Kovalo.koval", "Maria Bondarm.bondar", "Alex Marchenkoa.marchenko", "Sam Lees.lee", "Iryna Shevchenkoi.shevchenko",
			"@Open: Jane Smith", "@Open: Olena Koval", "@Open: Maria Bondar", "@Open: Alex Marchenko", "@Open: Sam Lee", "@Open: Iryna Shevchenko"},
		page: []string{"j.smithj.smith@example.org", "o.kovalo.koval@example.org", "m.bondarm.bondar@example.org", "a.marchenkoa.marchenko@example.org", "s.lees.lee@example.org", "i.shevchenkoi.shevchenko@example.org",
			"@Open: j.smith", "@Open: o.koval", "@Open: m.bondar", "@Open: a.marchenko", "@Open: s.lee", "@Open: i.shevchenko", "Skip to content"},
	},
	"uk": {
		mockup: []string{"Jane Smithj.smith", "Olena Kovalo.koval", "Maria Bondarm.bondar", "Alex Marchenkoa.marchenko", "Sam Lees.lee", "Iryna Shevchenkoi.shevchenko",
			"@Відкрити: Jane Smith", "@Відкрити: Olena Koval", "@Відкрити: Maria Bondar", "@Відкрити: Alex Marchenko", "@Відкрити: Sam Lee", "@Відкрити: Iryna Shevchenko"},
		page: []string{"j.smithj.smith@example.org", "o.kovalo.koval@example.org", "m.bondarm.bondar@example.org", "a.marchenkoa.marchenko@example.org", "s.lees.lee@example.org", "i.shevchenkoi.shevchenko@example.org",
			"@Відкрити: j.smith", "@Відкрити: o.koval", "@Відкрити: m.bondar", "@Відкрити: a.marchenko", "@Відкрити: s.lee", "@Відкрити: i.shevchenko", "Перейти до вмісту"},
	},
}

// TestUsers_MatchesMockup compares the list of users with its mockup in
// both languages (SPEC §21.3).
func TestUsers_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		r := e.get(pathUsers)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/users", r.body)
		d := usersDiff[lang]
		sameText(t, lang+"/admin-users.html", pageText(r.body, false), mockupText(t, lang, "admin-users.html"), d.mockup, d.page)
	}
}

// userDiff lists how the card of a user differs from its mockup: no
// display name, and a lock does not name the last address.
var userDiff = map[string]struct{ mockup, page []string }{
	"en": {
		mockup: []string{"/ Olena Koval", "Olena Koval", "Olena Koval", "o.koval Temporary lock until 10:46",
			"Until 10:46, after 10 failed sign-ins. Last address: 198.51.100.7 A temporary lock ends by itself."},
		page: []string{"/ o.koval", "o.koval", "o.koval", "o.koval@example.org Temporary lock until 10:46",
			"Until 10:46, after 10 failed sign-ins. A temporary lock ends by itself.", "Skip to content"},
	},
	"uk": {
		mockup: []string{"/ Olena Koval", "Olena Koval", "Olena Koval", "o.koval Тимчасове блокування до 10:46",
			"До 10:46, після 10 невдалих входів. Остання адреса: 198.51.100.7 Тимчасове блокування минає саме."},
		page: []string{"/ o.koval", "o.koval", "o.koval", "o.koval@example.org Тимчасове блокування до 10:46",
			"До 10:46, після 10 невдалих входів. Тимчасове блокування минає саме.", "Перейти до вмісту"},
	},
}

// TestUser_MatchesMockup compares the card of a user with its mockup in
// both languages (SPEC §21.3).
func TestUser_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		r := e.get(cardHref(dnKoval))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/user", r.body)
		d := userDiff[lang]
		sameText(t, lang+"/admin-user.html", pageText(r.body, false), mockupText(t, lang, "admin-user.html"), d.mockup, d.page)
	}
}

// adminsDiff lists how the page of administrators differs from its
// mockup: an administrator of the directory has no display name here, and
// the page names the account on each button and adds the note on links.
var adminsDiff = map[string]struct{ mockup, page []string }{
	"en": {
		mockup: []string{"j.smithJane Smith", "i.shevchenkoIryna Shevchenko", "s.leeSam Lee", "a.marchenkoAlex Marchenko", "m.bondarMaria Bondar",
			"Roles are set by directory groups in the configuration file. The emergency administrator is not listed."},
		page: []string{"j.smith", "i.shevchenko", "s.lee", "a.marchenko", "m.bondar", "Skip to content",
			"@Create a link: j.smith", "@Create a link: i.shevchenko", "@Create a link: s.lee", "@Create a link: a.marchenko",
			"Roles are set by directory groups in the configuration file. The emergency administrator is not listed. With a link an administrator signs in to the console for the first time, or after a lost console password or phone. A new link replaces the previous one."},
	},
	"uk": {
		mockup: []string{"j.smithJane Smith", "i.shevchenkoIryna Shevchenko", "s.leeSam Lee", "a.marchenkoAlex Marchenko", "m.bondarMaria Bondar",
			"Ролі задаються групами каталогу в конфігураційному файлі. Аварійного адміністратора в переліку немає."},
		page: []string{"j.smith", "i.shevchenko", "s.lee", "a.marchenko", "m.bondar", "Перейти до вмісту",
			"@Створити посилання: j.smith", "@Створити посилання: i.shevchenko", "@Створити посилання: s.lee", "@Створити посилання: a.marchenko",
			"Ролі задаються групами каталогу в конфігураційному файлі. Аварійного адміністратора в переліку немає. За посиланням адміністратор уперше входить у консоль або входить після втрати пароля консолі чи телефона. Нове посилання замінює попереднє."},
	},
}

// TestAdmins_MatchesMockup compares the page of administrators, with a
// role per section and the lost access, with its mockup in both
// languages (SPEC §32.3).
func TestAdmins_MatchesMockup(t *testing.T) {
	t.Parallel()
	set := day(12, 1, 9, 0)
	today, last := day(12, 10, 9, 12), day(12, 9, 16, 5)
	since, deletes := day(12, 2, 11, 0), time.Date(2027, 1, 1, 11, 0, 0, 0, time.UTC)
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			f.admins = []core.Admin{
				{Account: "j.smith", Role: core.RoleAdmin, Access: core.AccessOK, TOTP: true, TOTPOrigin: "link", ConsolePasswordApplies: true, ConsolePassword: &set, LastConsole: &today},
				{Account: "i.shevchenko", Role: core.RoleAdmin, Access: core.AccessOK, ConsolePasswordApplies: true,
					Link: &core.LinkInfo{Purpose: purposeConsole, By: "j.smith", Created: day(12, 10, 10, 40), Expires: day(12, 10, 18, 40)}},
				{Account: "s.lee", Role: core.RoleOperator, Access: core.AccessOK, TOTP: true, TOTPOrigin: "link", ConsolePasswordApplies: true, ConsolePassword: &set, LastConsole: &last},
				{Account: "a.marchenko", Role: core.RoleViewer, Access: core.AccessOK, TOTP: true, TOTPOrigin: "link", ConsolePasswordApplies: true},
			}
			f.lostAdmins = []core.LostAdmin{{Account: "m.bondar", Role: core.RoleOperator, Group: "aldap-operators", State: core.LostActive, Since: since, Deletes: &deletes}}
		})
		e.withPrivacy().signIn()
		r := e.get(pathAdmins)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/admins", r.body)
		d := adminsDiff[lang]
		sameText(t, lang+"/admin-admins.html", pageText(r.body, false), mockupText(t, lang, "admin-admins.html"), d.mockup, d.page)
	}
}
