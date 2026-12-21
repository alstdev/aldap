package admin

import (
	"html/template"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestCodes_Users covers TESTING 309 and SPEC §35.1: the filter «Without
// 2FA» exists while an application asks for a code, in proxy mode too; the
// list shows who has not connected 2FA.
func TestCodes_Users(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.set(func(f *fakeCore) { f.mode = core.ModeProxy })
	e.signIn()
	pill := template.HTMLEscapeString(e.text("users.filter.no_totp"))
	column := template.HTMLEscapeString(e.text("users.col.app"))
	if r := e.get(pathUsers); r.Code != http.StatusOK || strings.Contains(r.body, pill) || strings.Contains(r.body, column) {
		t.Errorf("the filter or the column without an application that asks for a code: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) {
		f.users.Counts[core.FilterNoTOTP] = 5
		f.users.Users[0].TOTP, f.users.Users[0].NoTOTP = false, true
	})
	r := e.get(pathUsers + "?filter=no_totp")
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	for _, want := range []string{pill, column, "<td>" + template.HTMLEscapeString(e.text("users.app.needed")) + "</td>"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the list lacks %q", want)
		}
	}
}

// TestCodes_App: the page of an application leads to the people without
// 2FA and says when it signs in again with a used code; the advice names
// separate passwords of the application only where they exist.
func TestCodes_App(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	link := `href="/users?app=wiki&amp;filter=no_totp"`
	title := func() string { return template.HTMLEscapeString(e.text("apps.repeats.title")) }
	e.core.set(func(f *fakeCore) { appsMockupState(f); f.users.Counts[core.FilterNoTOTP] = 0 })
	e.signIn()
	if r := e.get(appHref("wiki")); r.Code != http.StatusOK || strings.Contains(r.body, link) || strings.Contains(r.body, title()) {
		t.Errorf("a link to nobody or a hint without a reason: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) {
		f.users.Counts[core.FilterNoTOTP] = 3
		f.repeats = &core.RepeatedCodes{Refusals: 14, People: 2, Last: testNow}
	})
	r := e.get(appHref("wiki"))
	for _, want := range []string{link, template.HTMLEscapeString(e.text("apps.people.no_totp", "n", "3")), title(),
		template.HTMLEscapeString(e.text("apps.repeats.advice_vault"))} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if !strings.Contains(r.body, "14") {
		t.Error("the page does not count the refusals")
	}
}

// TestCodes_Refused: a refusal of the 2FA code stands at its field: one
// text for switching it on without what it needs, another for switching
// off the last one.
func TestCodes_Refused(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	for value, key := range map[string]string{"1": "capp.error.second_factor", "": "capp.error.second_factor_last"} {
		form := newAppForm()
		form.Set("base", "OU=NoCodes,DC=example,DC=org")
		if value != "" {
			form.Set("second_factor", value)
		}
		r := e.act(pathAppNew, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="second-error"`) {
			t.Errorf("%s: %d", key, r.Code)
		}
		e.has(r, key)
	}
}
