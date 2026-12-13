package admin

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// dirEnv is a panel of a core with the own directory, signed in, with the
// clock of the mockups of the directory.
func dirEnv(t *testing.T, lang string) *env {
	t.Helper()
	e := newEnv(t)
	e.now = dirNow
	e.core.standalone()
	if lang == "uk" {
		e.core.set(func(f *fakeCore) { f.dir.ukData() })
	}
	e.lang = langHeader[lang]
	e.signIn()
	return e
}

// dirMockup is one page of the own directory and its mockup.
type dirMockup struct {
	mockup string
	// prepare sets the fake core up and returns the answer of the page.
	page func(t *testing.T, e *env) resp
	// status is the expected status of the page.
	status int
	// onlyMockup and onlyPage are the differences per language.
	onlyMockup, onlyPage map[string][]string
}

func getPage(target string) func(t *testing.T, e *env) resp {
	return func(t *testing.T, e *env) resp { t.Helper(); return e.get(target) }
}

// newUserForm is the form of a new user in the unit people.
func newUserForm() url.Values {
	return url.Values{"unit": {ouPeople}, "uid": {"o.koval"}, "mail": {""}, "given": {""}, "sn": {"Koval"}, "cn": {""},
		"display": {""}, "phones": {""}, "mobiles": {"+1 555 0107"}, "title": {""}, "dept": {""}, "org": {""}, "emp": {""},
		"lang": {""}, "descr": {""}, "state": {"enabled"}, "until": {""}, "uidn": {""}, "home": {""}, "shell": {""},
		"f-room": {""}, "f-start": {""}, "f-skills": {""}}
}

// editForm is the form of the change of o.koval as the page shows it.
func editForm() url.Values {
	c := sampleDirCard()
	v := valuesOf(&c.DirUser, sampleDir().fields)
	form := url.Values{"id": {idKoval}, "version": {"7"}, "modified": {c.Modified.Format("2006-01-02T15:04:05Z07:00")}}
	for name, value := range v {
		if value != "" {
			form.Set(name, value)
		}
	}
	return form
}

// Differences every page of the directory has: a page has the link
// that skips the menu.
var dirCommon = map[string]struct{ mockup, page []string }{
	"en": {page: []string{"Skip to content"}},
	"uk": {page: []string{"Перейти до вмісту"}},
}

// en and uk build the differences of a page in both languages.
func langs(en, uk []string) map[string][]string { return map[string][]string{"en": en, "uk": uk} }

// standaloneNames: the list of users reads the copy of the directory,
// which holds no display names (docs/DECISIONS.md), as in vault.
var standaloneNames = struct{ mockup, page map[string][]string }{
	mockup: langs([]string{"Jane Smithj.smith", "@Open: Jane Smith", "Olena Kovalo.koval", "@Open: Olena Koval", "Nadia Lysenkon.lysenko",
		"@Open: Nadia Lysenko", "Sam Lees.lee", "@Open: Sam Lee", "Iryna Shevchenkoi.shevchenko", "@Open: Iryna Shevchenko"},
		[]string{"Jane Smithj.smith", "@Відкрити: Jane Smith", "Olena Kovalo.koval", "@Відкрити: Olena Koval", "Nadia Lysenkon.lysenko",
			"@Відкрити: Nadia Lysenko", "Sam Lees.lee", "@Відкрити: Sam Lee", "Iryna Shevchenkoi.shevchenko", "@Відкрити: Iryna Shevchenko"}),
	page: langs([]string{"j.smithj.smith@example.org", "@Open: j.smith", "o.kovalo.koval@example.org", "@Open: o.koval",
		"n.lysenkon.lysenko@example.org", "@Open: n.lysenko", "s.lees.lee@example.org", "@Open: s.lee",
		"i.shevchenkoi.shevchenko@example.org", "@Open: i.shevchenko"},
		[]string{"j.smithj.smith@example.org", "@Відкрити: j.smith", "o.kovalo.koval@example.org", "@Відкрити: o.koval",
			"n.lysenkon.lysenko@example.org", "@Відкрити: n.lysenko", "s.lees.lee@example.org", "@Відкрити: s.lee",
			"i.shevchenkoi.shevchenko@example.org", "@Відкрити: i.shevchenko"}),
}

var dirMockups = []dirMockup{
	{mockup: "admin-users-standalone.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.now = testNow
		return e.get(pathUsers)
	}, status: http.StatusOK, onlyMockup: standaloneNames.mockup, onlyPage: standaloneNames.page},
	{mockup: "admin-directory.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.confirmed(252 * time.Second)
		return e.get(dirHref(ouPeople, "", 1, ""))
	}, status: http.StatusOK},
	{mockup: "admin-directory-unit.html", page: getPage(dirHref(ouContractors, "", 1, openRename)), status: http.StatusOK},
	{mockup: "admin-user-new.html", page: getPage(pathDirUserNew + "?unit=" + ouPeople), status: http.StatusOK},
	{mockup: "admin-user-new-error.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		return e.act(pathDirUserNew, newUserForm())
	}, status: http.StatusUnprocessableEntity},
	{mockup: "admin-user-edit.html", page: getPage(formHref(idKoval)), status: http.StatusOK},
	{mockup: "admin-user-dn.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.set(func(f *fakeCore) {
			f.dir.ous = append(f.dir.ous, core.DirOU{ID: ouStaff, Name: "staff", DN: "ou=staff," + testBaseDN, Version: 1})
		})
		form := editForm()
		form.Set("uid", "olena.koval")
		form.Set("unit", ouStaff)
		form.Set("title", "Chief accountant")
		return e.act(pathDirUserEdit, form)
	}, status: http.StatusOK},
	{mockup: "admin-user-standalone.html", page: getPage(dirUserHref(idKoval)), status: http.StatusOK},
	// The mockup shows the form of a key and the confirmation of the
	// deletion at once; the page opens one form at a time.
	{mockup: "admin-user-standalone-actions.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.confirmed(252 * time.Second)
		return e.get(dirUserHref(idKoval) + "&open=key")
	}, status: http.StatusOK,
		onlyMockup: langs([]string{"Delete Olena Koval?", "Delete", "Cancel"}, []string{"Видалити Olena Koval?", "Видалити", "Скасувати"})},
	{mockup: "admin-user-standalone-actions.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.confirmed(252 * time.Second)
		return e.get(dirUserHref(idKoval) + "&open=delete")
	}, status: http.StatusOK,
		onlyMockup: langs(
			[]string{"Public key", "One line from a file ending in .pub. Accepted: Ed25519, ECDSA, security keys and RSA of 3072 bits or more.", "Add the key", "Cancel"},
			[]string{"Відкритий ключ", "Один рядок із файлу із закінченням .pub. Підходять Ed25519, ECDSA, апаратні ключі безпеки й RSA від 3072 біт.", "Додати ключ", "Скасувати"})},
	// A user marked for deletion has no account until restored: the card
	// shows the directory alone (docs/DECISIONS.md).
	{mockup: "admin-user-deleted.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.set(func(f *fakeCore) {
			c := f.dir.cards[idKoval]
			at := dirDay(12, 13, 11, 5)
			c.Deleted, c.Account = &at, nil
			c.History = append([]core.DirChange{{At: at, By: "j.smith", Action: core.ChangeDelete, Fields: []string{}}}, c.History...)
			f.dir.cards[idKoval] = c
		})
		return e.get(dirUserHref(idKoval))
	}, status: http.StatusOK,
		onlyMockup: langs([]string{
			"In the directory: Enabled · valid until 31 Dec 2026 Here: Not blocked Disabled: the user cannot sign in and is hidden from applications. A block here does the same and keeps a reason; it is shown on the Locks page.",
			"Password", "Set 3 months ago With a password link the user sets a new password on the password page. The current password works until then.",
			"Authenticator app", "Not connected The user connects the app on the password page after signing in."}, []string{
			"У каталозі: Увімкнено · діє до 31 груд. 2026 Тут: Не заблоковано Вимкнено: користувач не може входити й не показується застосункам. Блокування тут робить те саме і зберігає причину; його видно на сторінці «Блокування».",
			"Пароль", "Встановлено 3 місяці тому За посиланням користувач встановлює новий пароль на сторінці паролів. Чинний пароль діє, доки не встановлено новий.",
			"Застосунок-автентифікатор", "Не підключено Користувач підключає застосунок на сторінці паролів після входу."}),
		onlyPage: langs([]string{
			"In the directory: Enabled · valid until 31 Dec 2026 Disabled: the user cannot sign in and is hidden from applications. A block here does the same and keeps a reason; it is shown on the Locks page."},
			[]string{"У каталозі: Увімкнено · діє до 31 груд. 2026 Вимкнено: користувач не може входити й не показується застосункам. Блокування тут робить те саме і зберігає причину; його видно на сторінці «Блокування»."})},
	{mockup: "admin-bulk-confirm.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		return e.act(pathDirBulk, url.Values{"unit": {ouPeople}, "show": {core.ShowAll}, "page": {"1"}, "action": {core.BulkDelete},
			"ids": {"id-a.bilyk", "id-b.chornyi"}})
	}, status: http.StatusOK},
	{mockup: "admin-groups.html", page: getPage(pathGroupList), status: http.StatusOK},
	// The history of the directory keeps no names of members
	// (docs/DECISIONS.md).
	{mockup: "admin-group.html", page: getPage(groupHref("g-developers", 1, "")), status: http.StatusOK,
		onlyMockup: langs([]string{"Member added: o.koval"}, []string{"Додано члена: o.koval"}),
		onlyPage:   langs([]string{"Changed: Members"}, []string{"Змінено: Члени"})},
	{mockup: "admin-group-new.html", page: getPage(pathGroupNew), status: http.StatusOK},
	{mockup: "admin-fields.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.set(func(f *fakeCore) { f.dir.fields = mockupFields() })
		return e.get(pathFieldList)
	}, status: http.StatusOK, onlyMockup: userChanges.mockup, onlyPage: userChanges.page},
	{mockup: "admin-field.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.set(func(f *fakeCore) { f.dir.fields = mockupFields() })
		return e.get(fieldHref("room", ""))
	}, status: http.StatusOK, onlyMockup: userChangesForm},
	{mockup: "admin-field-new.html", page: getPage(pathFieldNew), status: http.StatusOK, onlyMockup: userChangesForm},
	{mockup: "admin-field-confirm.html", page: func(t *testing.T, e *env) resp {
		t.Helper()
		e.core.set(func(f *fakeCore) { f.dir.fields = mockupFields() })
		form := url.Values{"name": {"room"}, "version": {"3"}, "kind": {core.DirKindUser}, "len": {"Room"}, "luk": {"Кабінет"},
			"type": {core.FieldInteger}, "max": {""}, "personal": {"on"}}
		return e.act(pathFieldPage, form)
	}, status: http.StatusOK},
}

// userChanges and userChangesForm: the property «The user changes it»
// comes with the user page (stage 27c).
var (
	userChanges = struct{ mockup, page map[string][]string }{
		mockup: langs([]string{"Personal dataThe user changes it", "Personal dataThe user changes it", "Several valuesPersonal dataThe user changes it"},
			[]string{"Персональні даніЗмінює сам користувач", "Персональні даніЗмінює сам користувач", "Кілька значеньПерсональні даніЗмінює сам користувач"}),
		page: langs([]string{"Personal data", "Personal data", "Several valuesPersonal data"},
			[]string{"Персональні дані", "Персональні дані", "Кілька значеньПерсональні дані"}),
	}
	userChangesForm = langs([]string{"The user changes it", "Fields of users only. The user changes the value on the user page after confirming with the password and the 2FA code."},
		[]string{"Змінює сам користувач", "Лише для полів користувачів. Користувач змінює значення на своїй сторінці, підтвердивши паролем і кодом 2FA."})
)

// TestDirectory_MatchesMockups compares the pages of the own directory
// with their mockups, text by text, in both languages (SPEC §25.8).
func TestDirectory_MatchesMockups(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		for _, m := range dirMockups {
			e := dirEnv(t, lang)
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
