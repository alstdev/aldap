package admin

import (
	"net/http"
	"slices"
	"testing"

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
// differences are listed in docs/DECISIONS.md («Import page»): the
// section of the passwords of moved users comes with stage 28e; a single
// unit is a unit, not the top level; a report names entries by their
// login or name, as the core keeps no display names of skipped entries;
// the rule of a user name says how it starts; the dates of the panel
// write no «р.».
var importMockups = []dirMockup{
	{mockup: "admin-import.html", page: getPage(pathImport + "?notice=import-done&created=398&updated=3&skipped=5"), status: http.StatusOK,
		onlyMockup: langs(append([]string{"dc=example,dc=org"}, movedPasswords["en"]...), append([]string{"dc=example,dc=org"}, movedPasswords["uk"]...)),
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
			"Entry", "salesou=sales,dc=example,dc=org", "n.melnykuid=n.melnyk,ou=sales,dc=example,dc=org", "And 396 more entries."),
			append(slices.Clone(reportNames.page),
				"Імʼя користувача «Ivan Petrenko» недопустиме: малі латинські літери, цифри й . _ -, на початку літера або _, до 32 знаків.",
				"Користувачі без пароля входять із паролем сервера каталогу до 31 січ. 2027; після цього — лише встановивши пароль за посиланням.",
				"Запис", "salesou=sales,dc=example,dc=org", "n.melnykuid=n.melnyk,ou=sales,dc=example,dc=org", "І ще 396 записів."))},
}

// movedPasswords is the section of the passwords of moved users of the
// mockup of the Import page (stage 28e).
var movedPasswords = map[string][]string{
	"en": {"Passwords of moved users",
		"Until this day, a moved user without a password here signs in with the password of the directory server. When the server accepts it, the password is kept here, and from then on only this service checks it.",
		"Moved users", "412", "With a password here", "287", "Without a password", "125 ·", "Show", "Must change the password", "14",
		"Last day", "Set here.", "Save the date", "Return to the configuration file",
		"After this day, users without a password sign in only after setting one with a password link."},
	"uk": {"Паролі перенесених користувачів",
		"До цього дня перенесений користувач, у якого тут немає пароля, входить із паролем сервера каталогу. Якщо сервер його приймає, пароль зберігається тут, і відтоді його перевіряє лише цей сервіс.",
		"Перенесено користувачів", "412", "З паролем тут", "287", "Без пароля", "125 ·", "Показати", "Мають змінити пароль", "14",
		"Останній день", "Задано тут.", "Зберегти дату", "Повернути дату з конфігураційного файлу",
		"Після цього дня користувачі без пароля входять, лише встановивши пароль за посиланням."},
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
