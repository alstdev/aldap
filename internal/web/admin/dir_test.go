package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// dirAs is a panel of the own directory signed in with a role.
func dirAs(t *testing.T, role string) *env {
	t.Helper()
	e := newEnv(t)
	e.now = dirNow
	e.core.standalone()
	e.core.set(func(f *fakeCore) { f.role = role })
	e.signIn()
	return e
}

// dirForm is one form of the directory with the lowest role that may
// send it (SPEC §25.8).
type dirForm struct {
	name, path string
	form       func() url.Values
	role       string
	// call is the call of the core the form makes.
	call string
	// confirm marks a deletion or a mass action: a 2FA code within five
	// minutes instead of the step-up of a sensitive action.
	confirm bool
	// prepare sets the fake core up for the form.
	prepare func(f *fakeCore)
}

// emptyContractors empties the unit contractors: only an empty unit is
// deleted.
func emptyContractors(f *fakeCore) {
	for i := range f.dir.ous {
		if f.dir.ous[i].ID == ouContractors {
			f.dir.ous[i].Entries = 0
		}
	}
}

// dirEnvFor is a panel with a role, set up for a form.
func dirEnvFor(t *testing.T, role string, f dirForm) *env {
	t.Helper()
	e := dirAs(t, role)
	if f.prepare != nil {
		e.core.set(f.prepare)
	}
	return e
}

func unitPlace(unit string) url.Values {
	return url.Values{"unit": {unit}, "show": {core.ShowAll}, "page": {"1"}}
}

func with(v url.Values, pairs ...string) url.Values {
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return v
}

var dirForms = []dirForm{
	{name: "unit create", path: pathDirUnitNew, role: core.RoleAdmin, call: "ou-create interns | " + ouPeople,
		form: func() url.Values { return with(unitPlace(ouPeople), "name", "interns") }},
	{name: "unit change", path: pathDirUnitSet, role: core.RoleAdmin, call: "ou-update " + ouContractors + " | partners | " + ouPeople,
		form: func() url.Values {
			return with(unitPlace(ouContractors), "name", "partners", "parent", ouPeople, "version", "3")
		}},
	{name: "unit delete", path: pathDirUnitDel, role: core.RoleAdmin, call: "ou-delete " + ouContractors + " v3", confirm: true,
		prepare: emptyContractors,
		form: func() url.Values {
			return with(unitPlace(ouContractors), "parent", ouPeople, "version", "3")
		}},
	{name: "user create", path: pathDirUserNew, role: core.RoleOperator, call: "dir-user-create n.new",
		form: func() url.Values {
			v := newUserForm()
			v.Set("uid", "n.new")
			return v
		}},
	{name: "user save", path: pathDirUserEdit, role: core.RoleOperator, call: "dir-user-update " + idKoval + " v7",
		form: func() url.Values {
			v := editForm()
			v.Set("title", "Chief accountant")
			return v
		}},
	{name: "user disable", path: pathDirAccess, role: core.RoleOperator, call: "dir-user-update " + idKoval + " v7",
		form: func() url.Values { return url.Values{"id": {idKoval}, "version": {"7"}, "state": {"disabled"}} }},
	{name: "group join", path: pathDirGroups, role: core.RoleOperator, call: "dir-user-groups " + idKoval + " +g-staff -",
		form: func() url.Values { return url.Values{"id": {idKoval}, "group": {"staff"}} }},
	{name: "group leave", path: pathDirGroups, role: core.RoleOperator, call: "dir-user-groups " + idKoval + " + -g-developers",
		form: func() url.Values { return url.Values{"id": {idKoval}, "leave": {"g-developers"}} }},
	{name: "key add", path: pathDirKeys, role: core.RoleOperator, call: "dir-user-update " + idKoval + " v7",
		form: func() url.Values {
			return url.Values{"id": {idKoval}, "version": {"7"}, "key": {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyThree olena@desktop"}}
		}},
	{name: "key remove", path: pathDirKeyDel, role: core.RoleOperator, call: "dir-user-update " + idKoval + " v7",
		form: func() url.Values {
			return url.Values{"id": {idKoval}, "version": {"7"}, "index": {"1"}, "fingerprint": {"SHA256:p8Q2rT5vX1zB4nC7mK0jH3gF6dS9aL2wE5yU8iO1tRs"}}
		}},
	{name: "user delete", path: pathDirDelete, role: core.RoleAdmin, call: "dir-user-delete " + idKoval + " v7", confirm: true,
		form: func() url.Values { return url.Values{"id": {idKoval}, "version": {"7"}} }},
	{name: "user restore", path: pathDirRestore, role: core.RoleAdmin, call: "dir-user-restore " + idKoval,
		form: func() url.Values { return url.Values{"id": {idKoval}} }},
	{name: "group create", path: pathGroupNew, role: core.RoleAdmin, call: "group-create qa | " + ouGroups, form: newGroupForm},
	{name: "group save", path: pathGroupEdit, role: core.RoleAdmin, call: "group-update g-developers | developers | " + ouGroups,
		form: func() url.Values {
			v := groupEditForm()
			v.Set("descr", "Developers of the products")
			return v
		}},
	{name: "member add", path: pathGroupMembers, role: core.RoleOperator, call: "group-members g-developers +n.lysenko -",
		form: func() url.Values { return url.Values{"id": {"g-developers"}, "member": {"n.lysenko"}} }},
	{name: "member remove", path: pathGroupMembers, role: core.RoleOperator, call: "group-members g-developers + -id-o.koval",
		form: func() url.Values { return url.Values{"id": {"g-developers"}, "remove": {"id-o.koval"}} }},
	{name: "group delete", path: pathGroupDelete, role: core.RoleAdmin, call: "group-delete g-developers", confirm: true,
		form: func() url.Values { return url.Values{"id": {"g-developers"}, "version": {"9"}} }},
	{name: "group restore", path: pathGroupRestore, role: core.RoleAdmin, call: "group-restore g-developers",
		form: func() url.Values { return url.Values{"id": {"g-developers"}} }},
	{name: "field create", path: pathFieldNew, role: core.RoleAdmin, call: "field-create badge | user", form: newFieldForm},
	{name: "field save", path: pathFieldPage, role: core.RoleAdmin, call: "field-update room | string | false",
		form: func() url.Values {
			v := roomForm()
			v.Set("max", "32")
			return v
		}},
	{name: "field delete", path: pathFieldDelete, role: core.RoleAdmin, call: "field-delete room 412", confirm: true,
		prepare: func(f *fakeCore) { f.dir.fields = mockupFields() },
		form:    func() url.Values { return url.Values{"name": {"room"}, "confirm": {"412"}} }},
	{name: "field restore", path: pathFieldRestore, role: core.RoleAdmin, call: "field-restore shirtSize",
		form: func() url.Values { return url.Values{"name": {"shirtSize"}} }},
	{name: "mass disable", path: pathDirBulkRun, role: core.RoleOperator, call: "bulk disable 2", confirm: true,
		form: func() url.Values {
			return with(unitPlace(ouPeople), "action", core.BulkDisable, "ids", "id-a.bilyk", "ids", "id-b.chornyi",
				"confirm", sampleBulk().Confirm)
		}},
	{name: "mass delete", path: pathDirBulkRun, role: core.RoleAdmin, call: "bulk delete 2", confirm: true,
		form: func() url.Values {
			return with(unitPlace(ouPeople), "action", core.BulkDelete, "ids", "id-a.bilyk", "ids", "id-b.chornyi",
				"confirm", sampleBulk().Confirm)
		}},
}

// TestDirectory_RolesOfForms: every change of the directory with every
// role (SPEC §25.8, TESTING 113). A role below the one of the action
// gets a refusal and changes nothing; the others change the entry.
func TestDirectory_RolesOfForms(t *testing.T) {
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		for _, f := range dirForms {
			t.Run(role+" "+f.name, func(t *testing.T) {
				e := dirEnvFor(t, role, f)
				e.core.confirmed(time.Minute)
				r := e.act(f.path, f.form())
				allowed := roleRank[role] >= roleRank[f.role]
				switch {
				case allowed && r.Code != http.StatusSeeOther:
					t.Errorf("%s as %s: %d, want a redirect\n%s", f.name, role, r.Code, e.core.calls)
				case allowed && e.core.called(f.call) != 1:
					t.Errorf("%s as %s: no call %q in %v", f.name, role, f.call, e.core.calls)
				case !allowed && r.Code != http.StatusForbidden:
					t.Errorf("%s as %s: %d, want 403", f.name, role, r.Code)
				case !allowed && e.core.called(f.call) != 0:
					t.Errorf("%s as %s: the core changed %q", f.name, role, f.call)
				}
			})
		}
	}
}

// TestDirectory_SensitiveNeedsCode: a sensitive change after an old 2FA
// check asks for a code first and is made with it; a deletion or a mass
// action asks for the code on its confirmation once five minutes have
// passed (TESTING 113).
func TestDirectory_SensitiveNeedsCode(t *testing.T) {
	for _, f := range dirForms {
		t.Run(f.name, func(t *testing.T) {
			e := dirEnvFor(t, core.RoleAdmin, f)
			if f.confirm {
				// No check within five minutes: the confirmation comes again
				// with the field of the code.
				r := e.act(f.path, f.form())
				if r.Code != http.StatusForbidden || !strings.Contains(r.body, `name="code"`) || e.core.called(f.call) != 0 {
					t.Errorf("%s without a code: %d, field %v, calls %v", f.name, r.Code, strings.Contains(r.body, `name="code"`), e.core.calls)
				}
				e.has(r, "dir.code.expired")
				// A wrong code is refused by the core and named.
				r = e.act(f.path, with(f.form(), "code", "654321"))
				if r.Code != http.StatusForbidden || e.core.called("bad-code "+f.call) != 1 {
					t.Errorf("%s with a wrong code: %d, calls %v", f.name, r.Code, e.core.calls)
				}
				e.has(r, "dir.code.refused")
				// What is not a code never reaches the core.
				r = e.act(f.path, with(f.form(), "code", "12ab56"))
				if r.Code != http.StatusForbidden || e.core.called("bad-code "+f.call) != 1 || e.core.called("check "+f.call) != 2 {
					t.Errorf("%s with letters: %d, calls %v", f.name, r.Code, e.core.calls)
				}
				r = e.act(f.path, with(f.form(), "code", testCode))
				if r.Code != http.StatusSeeOther || e.core.called(f.call) != 1 {
					t.Errorf("%s with the code: %d, calls %v", f.name, r.Code, e.core.calls)
				}
				return
			}
			e.core.set(func(f *fakeCore) { f.stale = true })
			r := e.act(f.path, f.form())
			if r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) || !strings.Contains(r.body, `action="`+f.path+`"`) {
				t.Errorf("%s with an old check: %d, not the page of the code", f.name, r.Code)
				return
			}
			if e.core.called(f.call) != 0 {
				t.Errorf("%s: changed before the code", f.name)
			}
			r = e.act(f.path, with(f.form(), "otp", testCode))
			if r.Code != http.StatusSeeOther || e.core.called(f.call) != 1 {
				t.Errorf("%s with the code: %d, calls %v", f.name, r.Code, e.core.calls)
			}
		})
	}
}

// TestDirectory_ControlsByRole: the pages offer only what the role may
// do (SPEC §25.8).
func TestDirectory_ControlsByRole(t *testing.T) {
	t.Parallel()
	cases := []struct {
		role      string
		has, lack []string
	}{
		{core.RoleViewer, nil, []string{"dir.create_user", "dir.create_unit", "dir.rename", "dir.with_selected", "dir.card.change",
			"dir.card.add_group", "dir.card.add_key", "dir.card.delete"}},
		{core.RoleOperator, []string{"dir.create_user", "dir.with_selected", "dir.card.change", "dir.card.add_group",
			"dir.card.add_key"}, []string{"dir.create_unit", "dir.rename", "dir.card.delete"}},
		{core.RoleAdmin, []string{"dir.create_user", "dir.create_unit", "dir.rename", "dir.with_selected", "dir.card.change",
			"dir.card.add_group", "dir.card.add_key", "dir.card.delete"}, nil},
	}
	for _, c := range cases {
		e := dirAs(t, c.role)
		unit := e.get(dirHref(ouPeople, "", 1, ""))
		card := e.get(dirUserHref(idKoval))
		if unit.Code != http.StatusOK || card.Code != http.StatusOK {
			t.Fatalf("%s: %d %d", c.role, unit.Code, card.Code)
		}
		both := resp{body: unit.body + card.body}
		e.has(both, c.has...)
		e.hasNot(both, c.lack...)
		if disable := strings.Contains(card.body, `name="state" value="disabled"`); disable != (c.role != core.RoleViewer) {
			t.Errorf("%s: the card offers to disable the user: %v", c.role, disable)
		}
		checkboxes := strings.Contains(unit.body, `name="ids"`)
		if checkboxes != (c.role != core.RoleViewer) {
			t.Errorf("%s: checkboxes %v", c.role, checkboxes)
		}
		massDelete := strings.Contains(unit.body, `name="action" value="delete"`)
		if massDelete != (c.role == core.RoleAdmin) {
			t.Errorf("%s: mass deletion offered %v", c.role, massDelete)
		}
		for _, target := range []string{pathDirUserNew + "?unit=" + ouPeople, formHref(idKoval)} {
			if r := e.get(target); (r.Code == http.StatusOK) != (c.role != core.RoleViewer) {
				t.Errorf("%s: %s answers %d", c.role, target, r.Code)
			}
		}
	}
}

// TestDirectory_NotInOtherModes: in proxy and vault the pages and forms
// of the directory do not exist, and the menu has no «Directory»
// (TESTING 114).
func TestDirectory_NotInOtherModes(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{core.ModeProxy, core.ModeVault} {
		e := newEnv(t)
		e.core.set(func(f *fakeCore) { f.mode = mode })
		e.signIn()
		for _, target := range []string{pathDir, dirHref(ouPeople, "", 1, ""), dirUserHref(idKoval), dirUserChangesHref(idKoval), pathDirUserNew, formHref(idKoval),
			pathGroupList, groupHref("g-developers", 1, ""), pathGroupNew, pathGroupEdit + "?id=g-developers",
			pathFieldList, fieldHref("room", ""), pathFieldNew} {
			if r := e.get(target); r.Code != http.StatusNotFound {
				t.Errorf("%s: GET %s answers %d", mode, target, r.Code)
			}
		}
		for _, f := range dirForms {
			if r := e.act(f.path, f.form()); r.Code != http.StatusNotFound {
				t.Errorf("%s: POST %s answers %d", mode, f.path, r.Code)
			}
		}
		if e.core.called("dir-") != 0 || e.core.called("ou-") != 0 || e.core.called("bulk") != 0 || e.core.called("group-") != 0 ||
			e.core.called("field-") != 0 {
			t.Errorf("%s: calls of the directory %v", mode, e.core.calls)
		}
		home := e.get(pathUsers)
		if strings.Contains(home.body, `href="/directory"`) || strings.Contains(home.body, `href="/directory/user/new`) {
			t.Errorf("%s: the page links the directory", mode)
		}
		e.hasNot(home, "nav.directory", "nav.groups", "nav.fields", "top.confirm_left")
	}
}

// TestDirectory_FormKeepsInput: a refused form shows the values sent and
// names the error at its field (TESTING 115).
func TestDirectory_FormKeepsInput(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	form := newUserForm()
	form.Set("given", `Olena <b>"K"</b>`)
	form.Set("f-skills", "Excel\nSAP")
	r := e.act(pathDirUserNew, form)
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("taken user name: %d", r.Code)
	}
	for _, want := range []string{`id="uid-error"`, `aria-describedby="uid-hint uid-error"`, `aria-invalid="true"`, `href="#uid"`,
		`value="o.koval"`, `value="Koval"`, `value="Olena &lt;b&gt;&#34;K&#34;&lt;/b&gt;"`, "555 0107</textarea>", "Excel\nSAP</textarea>",
		`<option value="` + ouPeople + `" selected>`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the refused form lacks %s", want)
		}
	}
	e.has(r, "dir.form.error.uid_taken")
	if strings.Contains(r.body, "<b>") {
		t.Error("a value is written as markup")
	}

	// A number of Linux that only an administrator sets.
	op := dirAs(t, core.RoleOperator)
	form = newUserForm()
	form.Set("uid", "o.novak")
	form.Set("uidn", "1000")
	if r := op.act(pathDirUserNew, form); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="uidn-error"`) || !strings.Contains(r.body, `value="1000"`) {
		t.Errorf("a low number: %d", r.Code)
	} else {
		op.has(r, "dir.form.error.number_low")
	}

	// A value the panel converts is checked first; the core is not asked.
	form = newUserForm()
	form.Set("uid", "n.new")
	form.Set("until", "31.12.2026")
	before := e.core.called("dir-user-create")
	r = e.act(pathDirUserNew, form)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("dir-user-create") != before {
		t.Errorf("a wrong date: %d", r.Code)
	}
	e.has(r, "dir.form.error.date")
	if !strings.Contains(r.body, `value="31.12.2026"`) || !strings.Contains(r.body, `id="until-error"`) {
		t.Error("the date is not kept or not named")
	}

	// Another administrator changed the user in between: the form keeps
	// the values, names what changed, and the next save goes through.
	e.core.set(func(f *fakeCore) {
		c := f.dir.cards[idKoval]
		c.Version = 8
		c.History = append([]core.DirChange{{At: dirNow.Add(-time.Minute), By: "m.bondar", Action: core.ChangeUpdate,
			Fields: []string{"mail", "room"}}}, c.History...)
		f.dir.cards[idKoval] = c
	})
	edit := editForm()
	edit.Set("title", "Chief accountant")
	r = e.act(pathDirUserEdit, edit)
	if r.Code != http.StatusConflict {
		t.Fatalf("a conflict: %d", r.Code)
	}
	if !strings.Contains(r.body, e.text("dir.form.conflict", "fields", "E-mail, Room")) || !strings.Contains(r.body, `value="Chief accountant"`) ||
		!strings.Contains(r.body, `name="version" value="8"`) {
		t.Errorf("the conflict is not named or the values are lost:\n%s", r.body)
	}
	edit.Set("version", "8")
	if r = e.act(pathDirUserEdit, edit); r.Code != http.StatusSeeOther || e.core.called("dir-user-update "+idKoval+" v8") != 1 {
		t.Errorf("the save after a conflict: %d %v", r.Code, e.core.calls)
	}

	// A refused name of a unit keeps the form open with the name.
	r = e.act(pathDirUnitNew, with(unitPlace(""), "name", "people"))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="people"`) || !strings.Contains(r.body, `id="un-error"`) {
		t.Errorf("a taken unit name: %d", r.Code)
	}
	e.has(r, "dir.unit.exists")
}

// TestDirectory_DNChangeWarned: a rename or a move shows the change of the
// DN before it is made (TESTING 116).
func TestDirectory_DNChangeWarned(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	r := e.get(dirHref(ouPeople, "", 1, openRename))
	if !strings.Contains(r.body, e.text("dir.unit.dn_warning", "n", 191)) {
		t.Errorf("the rename of a unit does not warn about the DN of its %d entries", 191)
	}

	for _, change := range []struct{ name, uid, unit string }{
		{"rename", "olena.koval", ouPeople}, {"move", "o.koval", ouContractors},
	} {
		form := editForm()
		form.Set("uid", change.uid)
		form.Set("unit", change.unit)
		before := e.core.called("dir-user-update")
		r = e.act(pathDirUserEdit, form)
		if r.Code != http.StatusOK || e.core.called("dir-user-update") != before {
			t.Fatalf("%s: %d, or saved before the check", change.name, r.Code)
		}
		e.has(r, "dir.dn.title", "dir.dn.save", "dir.dn.back")
		wantDN := "uid=" + change.uid + "," + map[string]string{ouPeople: "ou=people," + testBaseDN, ouContractors: "ou=contractors,ou=people," + testBaseDN}[change.unit]
		if !strings.Contains(r.body, wantDN) || !strings.Contains(r.body, "uid=o.koval,ou=people,dc=example,dc=org") {
			t.Errorf("%s: the page lacks the DN now and after", change.name)
		}
		// Back to the form keeps the values.
		back := with(cloneValues(form), "back", "1")
		r = e.act(pathDirUserEdit, back)
		if r.Code != http.StatusOK || !strings.Contains(r.body, `value="`+change.uid+`"`) || e.core.called("dir-user-update") != before {
			t.Errorf("%s: back to the form: %d", change.name, r.Code)
		}
		// Saved with the new DN.
		r = e.act(pathDirUserEdit, with(cloneValues(form), "dn", "1"))
		if r.Code != http.StatusSeeOther || e.core.called("dir-user-update") != before+1 {
			t.Errorf("%s: saved with the new DN: %d", change.name, r.Code)
		}
		e.core.set(func(f *fakeCore) {
			c := f.dir.cards[idKoval]
			c.Version = 7
			f.dir.cards[idKoval] = c
		})
	}
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, list := range v {
		out[k] = append([]string(nil), list...)
	}
	return out
}

// TestDirectory_Timer: the header counts down the minutes a deletion
// needs no 2FA code; without them, or outside standalone, there is none.
func TestDirectory_Timer(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	r := e.get(pathDir)
	if strings.Contains(r.body, `role="timer"`) {
		t.Error("a countdown without a recent check")
	}
	e.core.confirmed(252 * time.Second)
	r = e.get(dirUserHref(idKoval) + "&open=delete")
	if !strings.Contains(r.body, `role="timer" data-left="252"`) || !strings.Contains(r.body, `<span class="timer-time">4:12</span>`) {
		t.Error("no countdown of 4:12")
	}
	if strings.Contains(r.body, `name="code"`) {
		t.Error("the confirmation asks for a code within five minutes")
	}
	r = e.act(pathDirDelete, url.Values{"id": {idKoval}, "version": {"7"}})
	if r.Code != http.StatusSeeOther || e.core.called("dir-user-delete") != 1 {
		t.Errorf("a deletion within five minutes: %d", r.Code)
	}

	v := newEnv(t)
	v.core.set(func(f *fakeCore) {
		f.dir = sampleDir()
		f.dir.confirmUntil = ptr(testNow.Add(time.Minute))
	})
	v.signIn()
	if r := v.get(pathUsers); strings.Contains(r.body, `role="timer"`) {
		t.Error("a countdown in vault")
	}
}

// TestDirectory_BulkList: a mass action shows the list first; nothing
// selected is named on the page; a list that changed since its
// confirmation is shown again.
func TestDirectory_BulkList(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	r := e.act(pathDirBulk, with(unitPlace(ouPeople), "action", core.BulkDisable))
	if r.Code != http.StatusUnprocessableEntity {
		t.Errorf("nothing selected: %d", r.Code)
	}
	e.has(r, "dir.bulk.none")

	r = e.act(pathDirBulk, with(unitPlace(ouPeople), "action", core.BulkDelete, "ids", "id-a.bilyk"))
	if r.Code != http.StatusOK || e.core.called("bulk delete") != 0 {
		t.Fatalf("the list: %d", r.Code)
	}
	webtest.CheckNoInline(t, "bulk", r.body)
	for _, want := range []string{`name="confirm" value="confirm-token-of-the-list"`, `name="ids" value="id-z.danylko"`, `data-once`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the confirmation lacks %s", want)
		}
	}

	e.core.confirmed(time.Minute)
	stale := with(unitPlace(ouPeople), "action", core.BulkDelete, "ids", "id-a.bilyk", "confirm", "confirm-of-an-older-list")
	r = e.act(pathDirBulkRun, stale)
	if r.Code != http.StatusConflict {
		t.Errorf("a changed list: %d", r.Code)
	}
	e.has(r, "dir.bulk.changed")

	// More users than a page holds are not a selection of the page.
	many := with(unitPlace(ouPeople), "action", core.BulkDisable)
	for i := range dirPerPage + 1 {
		many.Add("ids", "id-"+strings.Repeat("x", i%5+1)+string(rune('a'+i%26)))
	}
	if r = e.act(pathDirBulk, many); r.Code != http.StatusBadRequest {
		t.Errorf("too many users: %d", r.Code)
	}
}

// TestDirectory_UnitInUse: a unit an application searches in is not
// renamed, and the page names the applications.
func TestDirectory_UnitInUse(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	e.core.failWith("ou-update", &core.Error{Status: http.StatusConflict, Code: "in_use", Profiles: []string{"chat", "wiki"}})
	r := e.act(pathDirUnitSet, with(unitPlace(ouContractors), "name", "partners", "parent", ouPeople, "version", "3"))
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a unit in use: %d", r.Code)
	}
	if !strings.Contains(r.body, e.text("dir.unit.in_use", "names", "chat, wiki")) {
		t.Error("the page does not name the applications")
	}
}

// TestDirectory_UnknownAddresses: addresses the pages never link are not
// found.
func TestDirectory_UnknownAddresses(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	for _, target := range []string{
		pathDir + "?unit=ou-missing", pathDir + "?show=everything", pathDir + "?page=0", pathDir + "?open=nothing",
		pathDir + "?unit=a/b", pathDirUser, pathDirUser + "?id=id-missing", pathDirUser + "?id=" + idKoval + "&open=nothing",
		pathDirUserChanges, pathDirUserChanges + "?id=a/b", dirUserChangesHref("id-missing"), dirUserChangesHref(idKoval) + "&before=" + strings.Repeat("0", maxChangesKey+1),
	} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
}
