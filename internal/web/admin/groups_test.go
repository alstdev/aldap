package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// newGroupForm is the form of a new group qa in the unit groups.
func newGroupForm() url.Values {
	return url.Values{"unit": {ouGroups}, "cn": {"qa"}, "gidn": {""}, "descr": {""}, "f-costCentre": {"CC-100"}}
}

// groupEditForm is the form of the change of developers as the page
// shows it.
func groupEditForm() url.Values {
	g := sampleGroup()
	return url.Values{"id": {g.ID}, "version": {"9"}, "modified": {g.Modified.Format(time.RFC3339)}, "unit": {ouGroups},
		"cn": {"developers"}, "gidn": {"10003"}, "descr": {g.Description}, "f-costCentre": {"CC-042"}}
}

// newFieldForm is the form of a new field of users.
func newFieldForm() url.Values {
	return url.Values{"kind": {core.DirKindUser}, "name": {"badge"}, "len": {"Badge"}, "luk": {"Перепустка"},
		"type": {core.FieldString}, "max": {""}, "personal": {"on"}}
}

// roomForm is the form of the change of the field room as the page shows
// it.
func roomForm() url.Values {
	return url.Values{"name": {"room"}, "version": {"0"}, "len": {"Room"}, "luk": {"Кабінет"}, "type": {core.FieldString}, "max": {"16"}}
}

// TestGroups_ControlsByRole: the pages of groups and fields offer only
// what the role may do (SPEC §25.8).
func TestGroups_ControlsByRole(t *testing.T) {
	t.Parallel()
	cases := []struct {
		role                            string
		create, edit, members, del, fix bool
	}{
		{core.RoleViewer, false, false, false, false, false},
		{core.RoleOperator, false, false, true, false, false},
		{core.RoleAdmin, true, true, true, true, true},
	}
	for _, c := range cases {
		e := dirAs(t, c.role)
		list, group, fields := e.get(pathGroupList), e.get(groupHref("g-developers", 1, "")), e.get(pathFieldList)
		if list.Code != http.StatusOK || group.Code != http.StatusOK || fields.Code != http.StatusOK {
			t.Fatalf("%s: %d %d %d", c.role, list.Code, group.Code, fields.Code)
		}
		for _, check := range []struct {
			name string
			has  bool
			want bool
		}{
			{"create a group", strings.Contains(list.body, `href="/groups/new"`), c.create},
			{"change a group", strings.Contains(group.body, `href="/groups/edit?id=g-developers"`), c.edit},
			{"members", strings.Contains(group.body, `action="/groups/members"`), c.members},
			{"delete a group", strings.Contains(group.body, `open=delete`), c.del},
			{"add a field", strings.Contains(fields.body, `href="/fields/new"`), c.fix},
			{"change a field", strings.Contains(fields.body, `href="/fields/field?name=room"`), c.fix},
		} {
			if check.has != check.want {
				t.Errorf("%s: %s offered %v", c.role, check.name, check.has)
			}
		}
		for _, target := range []string{pathGroupNew, pathGroupEdit + "?id=g-developers", pathFieldNew, fieldHref("room", "")} {
			if r := e.get(target); (r.Code == http.StatusOK) != (c.role == core.RoleAdmin) {
				t.Errorf("%s: %s answers %d", c.role, target, r.Code)
			}
		}
	}
}

// TestGroups_List: the list searches, filters and pages; a marked group
// carries its chip.
func TestGroups_List(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	r := e.get(groupsHref("dev", "", 1))
	if r.Code != http.StatusOK || !strings.Contains(r.body, ">developers<") || strings.Contains(r.body, ">accountants<") {
		t.Errorf("search: %d", r.Code)
	}
	if e.core.called(`dir-groups "dev" "" all 1`) != 1 {
		t.Errorf("calls %v", e.core.calls)
	}
	at := dirDay(12, 10, 9, 0)
	e.core.set(func(f *fakeCore) {
		f.dir.groups = append(f.dir.groups, core.DirGroupItem{ID: "g-old", CN: "old", Parent: ouGroups, Deleted: &at, Modified: at})
	})
	r = e.get(groupsHref("", core.GroupsMarked, 1))
	if r.Code != http.StatusOK || !strings.Contains(r.body, ">old<") || strings.Contains(r.body, ">developers<") {
		t.Errorf("marked: %d", r.Code)
	}
	e.has(r, "dir.state.marked")
	r = e.get(groupsHref("nothing", "", 1))
	e.has(r, "groups.none_found")
	r = e.get(groupsHref("", "", 2))
	if !strings.Contains(r.body, `href="/groups?page=1"`) && !strings.Contains(r.body, `href="/groups"`) {
		t.Errorf("the second page links no first one")
	}
	for _, target := range []string{"/groups?show=other", "/groups?page=0", "/groups?page=x"} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
}

// TestGroups_FormKeepsInput: a refused form of a group shows the values
// sent and names the error at its field; a change another administrator
// made in between is named and the values stay (TESTING 115).
func TestGroups_FormKeepsInput(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	// Empty name and a number that is not one: the core is not asked.
	form := newGroupForm()
	form.Set("descr", `<b>"QA"</b>`)
	form.Set("cn", "")
	form.Set("gidn", "ten")
	r := e.act(pathGroupNew, form)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("group-create") != 0 {
		t.Fatalf("an empty name: %d %v", r.Code, e.core.calls)
	}
	for _, want := range []string{`id="cn-error"`, `id="gidn-error"`, `value="ten"`, `&lt;b&gt;&#34;QA&#34;&lt;/b&gt;</textarea>`, `value="CC-100"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the refused form lacks %s", want)
		}
	}
	if !strings.Contains(r.body, `href="#cn">`+e.text("groups.form.name")+"</a>") {
		t.Error("the form does not say which field to correct")
	}
	// A taken name is named at the field.
	form = newGroupForm()
	form.Set("cn", "Staff")
	r = e.act(pathGroupNew, form)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="Staff"`) {
		t.Errorf("a taken name: %d", r.Code)
	}
	e.has(r, "groups.form.name_taken")
	// A new group opens its page.
	if r = e.act(pathGroupNew, newGroupForm()); r.Code != http.StatusSeeOther || !strings.HasPrefix(r.Header().Get("Location"), groupHref("g-qa", 1, "")) {
		t.Errorf("a new group: %d %s", r.Code, r.Header().Get("Location"))
	}

	// Another administrator changed the group in between.
	e.core.set(func(f *fakeCore) {
		g := f.dir.groupCards["g-developers"]
		g.Version = 10
		g.History = append([]core.DirChange{{At: dirNow.Add(-time.Minute), By: "m.bondar", Action: core.ChangeUpdate,
			Fields: []string{"description", "costCentre", "member"}}}, g.History...)
		f.dir.groupCards["g-developers"] = g
	})
	edit := groupEditForm()
	edit.Set("descr", "Builders")
	r = e.act(pathGroupEdit, edit)
	if r.Code != http.StatusConflict {
		t.Fatalf("a conflict: %d", r.Code)
	}
	if !strings.Contains(r.body, e.text("groups.form.conflict", "fields", e.text("dir.form.descr")+", Cost center, "+e.text("groups.members"))) ||
		!strings.Contains(r.body, ">Builders</textarea>") || !strings.Contains(r.body, `name="version" value="10"`) {
		t.Errorf("the conflict is not named or the values are lost:\n%s", r.body)
	}
	edit.Set("version", "10")
	if r = e.act(pathGroupEdit, edit); r.Code != http.StatusSeeOther || e.core.called("group-update g-developers") != 2 {
		t.Errorf("the save after a conflict: %d %v", r.Code, e.core.calls)
	}
}

// TestGroups_DNChangeWarned: a rename or a move of a group shows the
// change of the DN first; the group every user is in is not renamed
// (TESTING 116).
func TestGroups_DNChangeWarned(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	form := groupEditForm()
	form.Set("cn", "builders")
	r := e.act(pathGroupEdit, form)
	if r.Code != http.StatusOK || e.core.called("group-update") != 0 {
		t.Fatalf("a rename: %d %v", r.Code, e.core.calls)
	}
	e.has(r, "groups.dn.text")
	for _, want := range []string{"cn=developers,ou=groups,dc=example,dc=org", "cn=builders,ou=groups,dc=example,dc=org",
		`action="/groups/edit"`, `name="cn" value="builders"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the check of the DN lacks %s", want)
		}
	}
	// Back to the form keeps the new name.
	if r = e.act(pathGroupEdit, with(clone(form), "back", "1")); r.Code != http.StatusOK || !strings.Contains(r.body, `value="builders"`) {
		t.Errorf("back: %d", r.Code)
	}
	if r = e.act(pathGroupEdit, with(clone(form), "dn", "1")); r.Code != http.StatusSeeOther || e.core.called("group-update g-developers | builders") != 1 {
		t.Errorf("the confirmed rename: %d %v", r.Code, e.core.calls)
	}

	// The core refuses the rename of the primary group: the form says why.
	e.core.set(func(f *fakeCore) {
		f.dir.info.Posix.Enabled, f.dir.info.Posix.PrimaryGroup = true, "developers"
		f.dir.groupErr = &core.Error{Status: http.StatusBadRequest, Code: "invalid", Field: "cn", Message: "primary group"}
	})
	r = e.act(pathGroupEdit, with(clone(form), "dn", "1"))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="cn-error"`) {
		t.Errorf("the primary group: %d", r.Code)
	}
	e.has(r, "groups.form.primary")
	// The same refusal of any other group is about the letters.
	e.core.set(func(f *fakeCore) { f.dir.info.Posix.PrimaryGroup = "users" })
	r = e.act(pathGroupEdit, with(clone(form), "dn", "1"))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="cn-error"`) {
		t.Errorf("a name that is refused: %d", r.Code)
	}
	e.has(r, "dir.unit.invalid")
}

// TestGroups_Members: a member is added by name and removed by its
// entry; a name the directory does not know is named at the field.
func TestGroups_Members(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleOperator)
	r := e.act(pathGroupMembers, url.Values{"id": {"g-developers"}, "member": {"nobody"}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="nobody"`) || !strings.Contains(r.body, `id="am-error"`) {
		t.Errorf("an unknown member: %d", r.Code)
	}
	e.has(r, "groups.no_member")
	r = e.act(pathGroupMembers, url.Values{"id": {"g-developers"}, "member": {""}})
	if r.Code != http.StatusUnprocessableEntity {
		t.Errorf("an empty name: %d", r.Code)
	}
	e.has(r, "dir.form.error.required")
	for _, bad := range []url.Values{{"id": {"g-developers"}, "member": {"a"}, "remove": {"b"}}, {"id": {"a/b"}, "member": {"a"}},
		{"id": {"g-developers"}, "member": {strings.Repeat("a", maxMemberLen+1)}}} {
		if r := e.act(pathGroupMembers, bad); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	r = e.get(groupHref("g-developers", 1, ""))
	// Members and the groups this one is in are not offered.
	if !strings.Contains(r.body, `<option value="n.lysenko">`) || !strings.Contains(r.body, `<option value="accountants">`) ||
		strings.Contains(r.body, `<option value="o.koval">`) || strings.Contains(r.body, `<option value="staff">`) ||
		strings.Contains(r.body, `<option value="developers">`) {
		t.Error("the field of a member offers the wrong names")
	}
}

// TestGroups_DeleteNeedsCode: the deletion of a group asks for the 2FA
// code once five minutes have passed and shows the form again with the
// reason (TESTING 113).
func TestGroups_DeleteNeedsCode(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	r := e.get(groupHref("g-developers", 1, openDelete))
	if !strings.Contains(r.body, `action="/groups/delete"`) || !strings.Contains(r.body, `name="code"`) {
		t.Error("the confirmation lacks the field of the code")
	}
	e.core.confirmed(time.Minute)
	r = e.get(groupHref("g-developers", 1, openDelete))
	if strings.Contains(r.body, `name="code"`) {
		t.Error("the code is asked within five minutes")
	}
	if r = e.act(pathGroupDelete, url.Values{"id": {"g-developers"}, "version": {"x"}}); r.Code != http.StatusBadRequest {
		t.Errorf("a wrong version: %d", r.Code)
	}
}

// TestGroups_Marked: a group marked for deletion shows the banner and the
// restore; its form leads back to the page.
func TestGroups_Marked(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		g := f.dir.groupCards["g-developers"]
		at := dirDay(12, 13, 9, 0)
		g.Deleted = &at
		f.dir.groupCards["g-developers"] = g
	})
	r := e.get(groupHref("g-developers", 1, openDelete))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `action="/groups/restore"`) || strings.Contains(r.body, `action="/groups/members"`) ||
		strings.Contains(r.body, `action="/groups/delete"`) {
		t.Errorf("a marked group: %d", r.Code)
	}
	e.has(r, "groups.marked", "groups.restore")
	if r = e.get(pathGroupEdit + "?id=g-developers"); r.Code != http.StatusSeeOther {
		t.Errorf("the form of a marked group: %d", r.Code)
	}
	for _, target := range []string{groupHref("g-nothing", 1, ""), pathGroupEdit + "?id=", groupHref("g-developers", 1, "other")} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
}
