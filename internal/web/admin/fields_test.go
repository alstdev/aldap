package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// fieldsEnv is a panel of an administrator with the fields of the
// mockups.
func fieldsEnv(t *testing.T) *env {
	t.Helper()
	e := dirAs(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.dir.fields = mockupFields() })
	return e
}

// plural is the text of a plural key for a number.
func (e *env) plural(key string, n int) string {
	e.t.Helper()
	cat := e.h.Renderer().Bundle().Catalog(ui.PickLang("", e.lang))
	return template.HTMLEscapeString(cat.N(key, n, "count", cat.Num(n)))
}

// mockupRoom is the form of the field room of the mockups as the page
// shows it.
func mockupRoom() url.Values {
	return url.Values{"name": {"room"}, "version": {"3"}, "len": {"Room"}, "luk": {"Кабінет"}, "type": {core.FieldString}, "max": {""},
		"personal": {"on"}}
}

// TestFields_FormKeepsInput: a refused form of a field shows the values
// sent and names the error at its field (TESTING 115).
func TestFields_FormKeepsInput(t *testing.T) {
	t.Parallel()
	e := fieldsEnv(t)
	form := newFieldForm()
	form.Set("name", "")
	form.Set("len", `<i>Badge</i>`)
	form.Set("type", "shade")
	form.Set("max", "-1")
	r := e.act(pathFieldNew, form)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("field-create") != 0 {
		t.Fatalf("a wrong form: %d %v", r.Code, e.core.calls)
	}
	for _, want := range []string{`id="name-error"`, `id="type-error"`, `id="max-error"`, `value="&lt;i&gt;Badge&lt;/i&gt;"`, `value="-1"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the refused form lacks %s", want)
		}
	}
	form = newFieldForm()
	form.Set("name", "Room")
	r = e.act(pathFieldNew, form)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="Room"`) {
		t.Errorf("a taken name: %d", r.Code)
	}
	e.has(r, "fields.error.name_taken")
	if r = e.act(pathFieldNew, newFieldForm()); r.Code != http.StatusSeeOther || e.core.called("field-create badge | user") != 1 {
		t.Errorf("a new field: %d %v", r.Code, e.core.calls)
	}
	if r = e.get(pathFieldNew + "?kind=group"); r.Code != http.StatusOK || !strings.Contains(r.body, `value="group" checked`) {
		t.Errorf("a new field of groups: %d", r.Code)
	}

	// Required for a field some entries lack: the form names how many.
	form = mockupRoom()
	form.Set("required", "on")
	r = e.act(pathFieldPage, form)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="required-error"`) {
		t.Errorf("required with gaps: %d", r.Code)
	}
	if !strings.Contains(r.body, e.plural("fields.conflict.required.users", 3)) {
		t.Errorf("the count of entries is not named")
	}

	// Another administrator changed the field in between.
	form = mockupRoom()
	form.Set("version", "2")
	form.Set("len", "Office")
	r = e.act(pathFieldPage, form)
	if r.Code != http.StatusConflict || !strings.Contains(r.body, `value="Office"`) || !strings.Contains(r.body, `name="version" value="3"`) {
		t.Errorf("a conflict: %d", r.Code)
	}
	e.has(r, "fields.edit_conflict")
}

// TestFields_TypeConfirmed: a new type of a field with values is
// confirmed on its own page with the number of values; the form comes
// back unchanged (SPEC §25.8).
func TestFields_TypeConfirmed(t *testing.T) {
	t.Parallel()
	e := fieldsEnv(t)
	form := mockupRoom()
	form.Set("type", core.FieldInteger)
	r := e.act(pathFieldPage, form)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="confirm" value="412"`) || e.core.called("field-update room | integer | true") != 0 {
		t.Fatalf("a new type: %d %v", r.Code, e.core.calls)
	}
	for _, want := range []string{`name="type" value="integer"`, `name="name" value="room"`, `action="/fields/field"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the confirmation lacks %s", want)
		}
	}
	if r = e.act(pathFieldPage, with(clone(form), "back", "1")); r.Code != http.StatusOK || !strings.Contains(r.body, `value="integer" selected`) {
		t.Errorf("back: %d", r.Code)
	}
	if r = e.act(pathFieldPage, with(clone(form), "confirm", "412")); r.Code != http.StatusSeeOther ||
		e.core.called("field-update room | integer | true") != 1 {
		t.Errorf("the confirmed type: %d %v", r.Code, e.core.calls)
	}
	// The number changed in between: the page asks again with the new one.
	e.core.set(func(f *fakeCore) { f.dir.confirmType = 413 })
	if r = e.act(pathFieldPage, with(clone(form), "confirm", "412")); r.Code != http.StatusOK || !strings.Contains(r.body, `name="confirm" value="413"`) {
		t.Errorf("a changed number: %d", r.Code)
	}
	if r = e.act(pathFieldPage, with(clone(form), "confirm", "x")); r.Code != http.StatusBadRequest {
		t.Errorf("a wrong number: %d", r.Code)
	}
}

// TestFields_Delete: the deletion of a field names the values kept, asks
// for the 2FA code once five minutes have passed, and shows the page
// again when the number of values changed (TESTING 113).
func TestFields_Delete(t *testing.T) {
	t.Parallel()
	e := fieldsEnv(t)
	r := e.get(fieldHref("room", openDelete))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `action="/fields/delete"`) || !strings.Contains(r.body, `name="confirm" value="412"`) ||
		!strings.Contains(r.body, `name="code"`) {
		t.Fatalf("the confirmation: %d", r.Code)
	}
	e.core.confirmed(time.Minute)
	r = e.act(pathFieldDelete, url.Values{"name": {"room"}, "confirm": {"400"}})
	if r.Code != http.StatusConflict || !strings.Contains(r.body, `name="confirm" value="412"`) {
		t.Errorf("a changed number: %d", r.Code)
	}
	e.has(r, "fields.delete_changed")
	for _, bad := range []url.Values{{"name": {"room"}, "confirm": {"-1"}}, {"name": {"9room"}, "confirm": {"0"}}, {"name": {"room"}}} {
		if r := e.act(pathFieldDelete, bad); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	if r = e.act(pathFieldDelete, url.Values{"name": {"room"}, "confirm": {"412"}}); r.Code != http.StatusSeeOther ||
		e.core.called("field-delete room 412") != 1 {
		t.Errorf("the deletion: %d %v", r.Code, e.core.calls)
	}
	// A deleted field has no page of its own.
	if r = e.get(fieldHref("shirtSize", "")); r.Code != http.StatusSeeOther {
		t.Errorf("a deleted field: %d", r.Code)
	}
	for _, target := range []string{fieldHref("nothing", ""), fieldHref("room", "other"), fieldHref("9room", ""), pathFieldNew + "?kind=other"} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
}

// TestFields_RestoreRefused: a restore the values of a required or
// unique field no longer allow is refused on the list with the number of
// entries in the way.
func TestFields_RestoreRefused(t *testing.T) {
	t.Parallel()
	e := fieldsEnv(t)
	r := e.act(pathFieldRestore, url.Values{"name": {"badgeNumber"}})
	if r.Code != http.StatusConflict || !strings.Contains(r.body, `id="alert"`) {
		t.Errorf("a refused restore: %d", r.Code)
	}
	if !strings.Contains(r.body, e.plural("fields.restore_refused.required.users", 2)) {
		t.Error("the refusal does not name the entries")
	}
	if r = e.act(pathFieldRestore, url.Values{"name": {"shirtSize"}}); r.Code != http.StatusSeeOther {
		t.Errorf("a restore: %d", r.Code)
	}
	if r = e.act(pathFieldRestore, url.Values{"name": {"a b"}}); r.Code != http.StatusBadRequest {
		t.Errorf("a wrong name: %d", r.Code)
	}
}
