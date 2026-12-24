package admin

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// importEnv is a panel of a core with the own directory, signed in, with
// the clock of the mockups of the Import page.
func importEnv(t *testing.T, lang string) *env {
	t.Helper()
	e := dirEnv(t, lang)
	e.now = importNow
	return e
}

// importMockups are the pages of the import and their mockups. The
// differences are listed in docs/DECISIONS.md («Import page»): a single
// unit is a unit, not the top level; a report names entries by their
// login or name, as the core keeps no display names of skipped entries;
// the rule of a user name says how it starts; the dates of the panel
// write no «р.».
var importMockups = []dirMockup{
	{mockup: "admin-import.html", page: getPage(pathImport + "?notice=import-done&created=398&updated=3&skipped=5"), status: http.StatusOK,
		onlyMockup: langs([]string{"dc=example,dc=org"}, []string{"dc=example,dc=org"}),
		onlyPage: langs([]string{"dc=example,dc=org / people / contractors", "dc=example,dc=org / service"},
			[]string{"dc=example,dc=org / people / contractors", "dc=example,dc=org / service"})},
	{mockup: "admin-import-report.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.set(func(f *fakeCore) { f.imp.kept = true })
		return e.get(checkHref(testCheckID, false))
	}, status: http.StatusOK,
		onlyMockup: langs(append(slices.Clone(reportNames.mockup),
			"The user name «Ivan Petrenko» is not allowed: lowercase Latin letters, digits and . _ -, up to 32 characters."),
			append(slices.Clone(reportNames.mockupUK),
				"Імʼя користувача «Ivan Petrenko» недопустиме: малі латинські літери, цифри й . _ -, до 32 знаків.",
				"Користувачі без пароля входять із паролем сервера каталогу до 31 січ. 2027 р.; після цього — лише встановивши пароль за посиланням.")),
		onlyPage: langs(append(slices.Clone(reportNames.page),
			"The user name «Ivan Petrenko» is not allowed: lowercase Latin letters, digits and . _ -, starting with a letter or _, up to 32 characters.",
			"Entry", "After the import", "salesou=sales,dc=example,dc=org", "n.melnykuid=n.melnyk,ou=sales,dc=example,dc=org", "The account is active", "And 396 more entries."),
			append(slices.Clone(reportNames.page),
				"Імʼя користувача «Ivan Petrenko» недопустиме: малі латинські літери, цифри й . _ -, на початку літера або _, до 32 знаків.",
				"Користувачі без пароля входять із паролем сервера каталогу до 31 січ. 2027; після цього — лише встановивши пароль за посиланням.",
				"Запис", "Після імпорту", "salesou=sales,dc=example,dc=org", "n.melnykuid=n.melnyk,ou=sales,dc=example,dc=org", "Обліковий запис діє", "І ще 396 записів."))},
}

// reportNames: the mockup of a report names entries by display name, the
// page by login or name.
var reportNames = struct{ mockup, mockupUK, page []string }{
	mockup: []string{"Olena Kovaluid=o.koval,ou=sales,dc=old,dc=example,dc=org", "Anna Bilykuid=a.bilyk2,ou=finance,dc=old,dc=example,dc=org",
		"Scanneruid=scanner,ou=devices,dc=old,dc=example,dc=org", "IT staffcn=it-staff,ou=groups,dc=old,dc=example,dc=org",
		"Marta Oliinykm.oliinyk", "Lev Morozl.moroz", "Roman Usenkor.usenko", "Sofia Vasylenkos.vasylenko",
		"Mykola Pavlenkouid=m.pavlenko,ou=sales,dc=old,dc=example,dc=org", "Oksana Rudenkouid=o.rudenko,ou=people,dc=old,dc=example,dc=org",
		"Oleh Savchukuid=o.savchuk,ou=finance,dc=old,dc=example,dc=org"},
	mockupUK: []string{"Olena Kovaluid=o.koval,ou=sales,dc=old,dc=example,dc=org", "Anna Bilykuid=a.bilyk2,ou=finance,dc=old,dc=example,dc=org",
		"Сканерuid=scanner,ou=devices,dc=old,dc=example,dc=org", "IT staffcn=it-staff,ou=groups,dc=old,dc=example,dc=org",
		"Marta Oliinykm.oliinyk", "Lev Morozl.moroz", "Roman Usenkor.usenko", "Sofia Vasylenkos.vasylenko",
		"Mykola Pavlenkouid=m.pavlenko,ou=sales,dc=old,dc=example,dc=org", "Oksana Rudenkouid=o.rudenko,ou=people,dc=old,dc=example,dc=org",
		"Oleh Savchukuid=o.savchuk,ou=finance,dc=old,dc=example,dc=org"},
	page: []string{"o.kovaluid=o.koval,ou=sales,dc=old,dc=example,dc=org", "a.bilyk2uid=a.bilyk2,ou=finance,dc=old,dc=example,dc=org",
		"scanneruid=scanner,ou=devices,dc=old,dc=example,dc=org", "it-staffcn=it-staff,ou=groups,dc=old,dc=example,dc=org",
		"m.oliinyk", "l.moroz", "r.usenko", "s.vasylenko",
		"m.pavlenkouid=m.pavlenko,ou=sales,dc=old,dc=example,dc=org", "o.rudenkouid=o.rudenko,ou=people,dc=old,dc=example,dc=org",
		"o.savchukuid=o.savchuk,ou=finance,dc=old,dc=example,dc=org"},
}

// mockupSection is the part of the visible text of a page from the
// heading from up to the footer.
func mockupSection(t *testing.T, texts []string, from string) []string {
	t.Helper()
	start := slices.Index(texts, from)
	if start < 0 {
		t.Fatalf("no %q in %q", from, texts)
	}
	out := texts[start:]
	for i, s := range out {
		if strings.HasPrefix(s, "Insigno ALDAP ") {
			return out[:i]
		}
	}
	return out
}

// TestSettingsNT_MatchesMockup compares the part of the settings about
// the NT hashes with its mockup, in both languages; the rest of the
// mockup is the settings page as it is.
func TestSettingsNT_MatchesMockup(t *testing.T) {
	t.Parallel()
	heading := map[string]string{"en": "NT hashes", "uk": "NT-хеші"}
	for _, lang := range []string{"en", "uk"} {
		e := dirEnv(t, lang)
		e.core.set(func(f *fakeCore) {
			f.settings.NTHash = &core.NTHash{Enabled: true, Group: "cn=network-admins,ou=groups,dc=example,dc=org", Accounts: 7}
		})
		r := e.get(pathSettings)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/admin-settings-nt-hash.html", r.body)
		sameText(t, lang+"/admin-settings-nt-hash.html", mockupSection(t, pageText(r.body, false), heading[lang]),
			mockupSection(t, mockupText(t, lang, "admin-settings-nt-hash.html"), heading[lang]), nil, nil)
		// Off: the state and where it is set, no count and no warning.
		e.core.set(func(f *fakeCore) { f.settings.NTHash = &core.NTHash{} })
		got := mockupSection(t, pageText(e.get(pathSettings).body, false), heading[lang])
		want := map[string][]string{"en": {"NT hashes", "State", "Off", "It is set in the configuration file."},
			"uk": {"NT-хеші", "Стан", "Вимкнено", "Його задають у конфігураційному файлі."}}
		if !slices.Equal(got, want[lang]) {
			t.Errorf("%s off: %q", lang, got)
		}
	}
}

// TestImport_MatchesMockups compares the pages of the import with their
// mockups, text by text, in both languages.
func TestImport_MatchesMockups(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		for _, m := range importMockups {
			e := importEnv(t, lang)
			r := m.page(t, e)
			if r.Code != m.status {
				t.Errorf("%s/%s: %d, want %d\n%s", lang, m.mockup, r.Code, m.status, r.Header().Get("Location"))
				continue
			}
			webtest.CheckNoInline(t, lang+"/"+m.mockup, r.body)
			c := dirCommon[lang]
			sameText(t, lang+"/"+m.mockup, pageText(r.body, false), mockupText(t, lang, m.mockup),
				append(slices.Clone(c.mockup), m.onlyMockup[lang]...), append(slices.Clone(c.page), m.onlyPage[lang]...))
		}
	}
}
