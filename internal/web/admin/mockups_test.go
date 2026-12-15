package admin

import (
	"crypto/tls"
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

// TestSignIn_Stopped_MatchesMockup: while the directory refuses the
// service account, a right console password and code get the page of
// the mockup; the form keeps the name (SPEC §32.4).
func TestSignIn_Stopped_MatchesMockup(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.core.mode, e.lang = core.ModeVault, langHeader[lang]
		e.core.failWith("login", coreError(http.StatusServiceUnavailable, "service_refused"))
		e.get(pathSignIn)
		r := e.post(pathSignIn, signInForm(testUser, testPassword, testCode))
		if r.Code != http.StatusServiceUnavailable || e.cookies[cookieSession] != "" {
			t.Fatalf("%s: status %d, session %q", lang, r.Code, e.cookies[cookieSession])
		}
		webtest.CheckNoInline(t, lang+"/admin-sign-in-stopped.html", r.body)
		sameText(t, lang+"/admin-sign-in-stopped.html", pageText(r.body, false), mockupText(t, lang, "admin-sign-in-stopped.html"), nil, nil)
		if !strings.Contains(r.body, `value="`+testUser+`"`) {
			t.Errorf("%s: the form lost the name", lang)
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

// serversOverview is the overview of admin-overview-servers.html: the
// causes of the server states, backups, TLS key exchange and the weaker
// settings (SPEC §32.3, §32.4).
func serversOverview() core.Overview {
	at := func(h, m int) string {
		return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC).Format(time.RFC3339Nano)
	}
	ov := sampleOverview()
	ov.Upstreams = []core.Upstream{
		{Name: "ad", Servers: []core.UpstreamServer{
			{URL: "ldaps://dc1.example.org:636", State: "up", LatencyMS: ptr(11.4), Since: ptr(testNow.Add(-48 * time.Hour)), KeyExchange: tls.X25519MLKEM768.String()},
			{URL: "ldaps://dc2.example.org:636", State: "down", Since: ptr(time.Date(2026, 12, 10, 9, 41, 0, 0, time.UTC)), Cause: &core.Cause{Class: "timeout"}},
		}},
		{Name: "ldap2", Servers: []core.UpstreamServer{{URL: "ldap://ldap2.example.org:389", State: "up", LatencyMS: ptr(1.6)}}},
	}
	ov.Store.Backup = &core.StoreBackup{Every: "24h0m0s", Keep: 7, Last: ptr(time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC))}
	ov.KeyExchange = core.KeyExchangeDay{PostQuantum: 1204, Classic: 37}
	ov.Warnings = []core.SettingWarning{
		{Key: "profile.wiki.include_disabled", Message: "true: the application wiki sees the accounts that are disabled in the directory"},
		{Key: "directory.on_service_refusal", Message: "use_copy: while the directory refuses the service account, people sign in from the copy"},
		{Key: "upstream.ldap2.disabled_filter", Message: "empty: ALDAP does not know which accounts the directory has disabled"},
	}
	ov.Events = []core.Event{
		{TS: at(3, 0), Event: "store_backup_done", Level: "low", Data: map[string]any{"file": "aldap-store-20261210T030000Z.tar", "bytes": float64(5 << 20), "keep": float64(7)}},
		{TS: at(9, 41), Event: "upstream_down", Level: "medium", UpstreamServer: "ldaps://dc2.example.org:636", Data: map[string]any{"state": "down", "class": "timeout"}},
		{TS: at(10, 5), Event: "password_link_created", Level: "low", Account: "m.bondar", ClientIP: "192.0.2.15", Data: map[string]any{"by": "j.smith"}},
		{TS: at(10, 42), Event: "attack_start", Level: "high", Data: map[string]any{"kind": "spray", "ips": []any{"203.0.113.24"}, "accounts_count": float64(14)}},
	}
	return ov
}

// refusedOverview is the overview of admin-overview-refused.html: the
// directory refuses the password of the service account.
func refusedOverview() core.Overview {
	at := func(h, m int) string {
		return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC).Format(time.RFC3339Nano)
	}
	ov := sampleOverview()
	ov.Upstreams = []core.Upstream{{Name: "ad", Refused: true, Servers: []core.UpstreamServer{
		{URL: "ldaps://dc1.example.org:636", State: "refused", Since: ptr(time.Date(2026, 12, 10, 10, 12, 0, 0, time.UTC)),
			Cause: &core.Cause{Class: core.CauseServiceBind, ResultCode: 49, ADData: "52e"}, Suspended: true},
		{URL: "ldaps://dc2.example.org:636", State: "up", LatencyMS: ptr(9.0)},
	}}}
	ov.Replicas[0].AgeS = 25 * 60
	ov.Events = []core.Event{
		{TS: at(10, 12), Event: "upstream_service_bind_suspended", Level: "high", UpstreamServer: "ldaps://dc1.example.org:636",
			Data: map[string]any{"server": "ldaps://dc1.example.org:636", "reason_code": float64(49), "ad_data": "52e"}},
		{TS: at(10, 14), Event: "web_login_fail", Level: "medium", Account: "o.koval", ClientIP: "198.51.100.7", Reason: "service_refused"},
	}
	return ov
}

// healthDiff lists how the two overviews of Stage 31e differ from their
// mockups. notBuilt: the titles of the applications (Stage 31f); added:
// the columns of the applications the page still has, the servers of the
// directory the weaker setting names, and, while the directory refuses
// the service account, the cards the mockup leaves out and the name of
// the administrator of the test.
var healthDiff = map[string]map[string]struct{ notBuilt, added []string }{
	"admin-overview-servers.html": {
		"en": {
			notBuilt: []string{"Chat", "Wiki", "CRM"},
			added:    []string{"Skip to content", "ldap2.example.org Available · 2 ms", "Transition period", "No password", "Until 9 Jan 2027", "146", "Ended", "0", "—", "—"},
		},
		"uk": {
			notBuilt: []string{"Чат", "Вікі", "CRM"},
			added:    []string{"Перейти до вмісту", "ldap2.example.org Доступний · 2 мс", "Перехідний період", "Без пароля", "До 9 січ. 2027", "146", "Завершено", "0", "—", "—"},
		},
	},
	"admin-overview-refused.html": {
		"en": {
			notBuilt: []string{"emergency"},
			added: []string{"Skip to content", "j.smith", "Blocks", "7 blocked here Temporary locks: 3 accounts, 5 addresses", "All blocks",
				"Applications", "Applications are set in the configuration file.", "Application", "Port", "Passwords", "2FA code after the password",
				"Transition period", "No password", "Sign-ins today", "chat", "6636", "Stored here", "Off", "Until 9 Jan 2027", "146", "412",
				"wiki", "6637", "Stored here", "On", "Ended", "0", "87", "crm", "6638", "Checked by the directory", "Off", "53", "—", "—"},
		},
		"uk": {
			notBuilt: []string{"emergency"},
			added: []string{"Перейти до вмісту", "j.smith", "Блокування", "7 заблоковано тут Тимчасові блокування: 3 облікові записи, 5 адрес", "Усі блокування",
				"Застосунки", "Застосунки задаються у файлі конфігурації.", "Застосунок", "Порт", "Паролі", "Код 2FA після пароля",
				"Перехідний період", "Без пароля", "Входів сьогодні", "chat", "6636", "Зберігаються тут", "Вимкнено", "До 9 січ. 2027", "146", "412",
				"wiki", "6637", "Зберігаються тут", "Увімкнено", "Завершено", "0", "87", "crm", "6638", "Перевіряє каталог", "Вимкнено", "53", "—", "—"},
		},
	},
}

// TestOverview_States_MatchMockups compares the overview with the
// mockups of the states of Stage 31e in both languages. Not parallel:
// each subtest holds an environment (CLAUDE.md, «Lessons»).
func TestOverview_States_MatchMockups(t *testing.T) {
	for _, tc := range []struct {
		mockup string
		ov     func() core.Overview
	}{{"admin-overview-servers.html", serversOverview}, {"admin-overview-refused.html", refusedOverview}} {
		for _, lang := range []string{"en", "uk"} {
			t.Run(tc.mockup+"/"+lang, func(t *testing.T) {
				e := newEnv(t).withPrivacy()
				e.lang = langHeader[lang]
				e.core.overview = tc.ov()
				e.signIn()
				r := e.get("/")
				if r.Code != http.StatusOK {
					t.Fatalf("status %d", r.Code)
				}
				webtest.CheckNoInline(t, lang+"/"+tc.mockup, r.body)
				d := healthDiff[tc.mockup][lang]
				sameText(t, lang+"/"+tc.mockup, pageText(r.body, false), mockupText(t, lang, tc.mockup), d.notBuilt, d.added)
			})
		}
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
