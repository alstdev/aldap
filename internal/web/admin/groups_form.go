package admin

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// groupAttrs are the names of the fixed fields of the form of a group
// with the attributes they set.
var groupAttrs = []struct{ name, attr string }{
	{"unit", "parent"}, {"cn", "cn"}, {"gidn", "gidNumber"}, {"descr", "description"},
}

// groupFormState is what the form of a group shows besides its fields.
type groupFormState struct {
	// Group is the group a change is about; nil for a new one.
	Group  *core.DirGroupCard
	Values map[string]string
	// Errors are the problems of the fields by their names.
	Errors map[string]string
	// Conflict is the message of a change another administrator made.
	Conflict string
}

// groupValues returns the values of a group as the form shows them.
func groupValues(g *core.DirGroupCard, fields []core.DirField) map[string]string {
	v := map[string]string{"unit": g.Parent, "cn": g.CN, "gidn": strconv.FormatInt(g.GIDNumber, 10), "descr": g.Description}
	customValues(g.Fields, fields, v)
	return v
}

// readGroupValues reads the values of the form of a group; false for a
// form the page never sends.
func readGroupValues(r *http.Request, fields []core.DirField) (map[string]string, bool) {
	v := map[string]string{}
	for _, f := range groupAttrs {
		value := strings.ReplaceAll(r.PostForm.Get(f.name), "\r\n", "\n")
		if len(value) > maxFormValue {
			return nil, false
		}
		v[f.name] = strings.TrimSpace(value)
	}
	if !idOK(v["unit"]) || !readCustom(r, fields, v) {
		return nil, false
	}
	return v, true
}

// groupInput turns the values of the form into a change of a group.
func groupInput(p *panelPage, v map[string]string, fields []core.DirField, created bool) (core.DirGroupInput, map[string]string) {
	str := func(name string) *string { s := v[name]; return &s }
	in := core.DirGroupInput{Parent: str("unit"), CN: str("cn"), Description: str("descr"), Fields: customInput(v, fields, created)}
	problems := map[string]string{}
	if v["cn"] == "" {
		problems["cn"] = p.T("dir.form.error.required")
	}
	if v["gidn"] != "" {
		n, err := strconv.ParseInt(v["gidn"], 10, 64)
		if err != nil || n < 1 {
			problems["gidn"] = p.T("dir.form.error.invalid")
		}
		in.GIDNumber = &n
	}
	return in, problems
}

// groupFormName returns the name of the field of the form of a group that
// sets an attribute.
func groupFormName(attr string, fields []core.DirField) string {
	for _, f := range groupAttrs {
		if f.attr == attr {
			return f.name
		}
	}
	for i := range fields {
		if strings.EqualFold(fields[i].Name, attr) {
			return customPrefix + fields[i].Name
		}
	}
	return ""
}

// groupRefusal reads a refused value of a save into the problems of the
// form; false for a refusal the form does not explain. primary marks the
// rename of the group every user is in.
func groupRefusal(p *panelPage, err error, v map[string]string, fields []core.DirField, primary bool, problems map[string]string) bool {
	var e *core.Error
	if !errors.As(err, &e) || (e.Code != "exists" && e.Code != "invalid") {
		return false
	}
	name := groupFormName(e.Field, fields)
	switch {
	case name == "":
		name = "cn"
		problems[name] = p.T("dir.form.error.invalid")
	case e.Code == "exists" && name == "cn":
		problems[name] = p.T("groups.form.name_taken")
	case e.Code == "exists" && name == "gidn":
		problems[name] = p.T("dir.form.error.number_taken")
	case e.Code == "exists":
		problems[name] = p.T("dir.form.error.taken")
	case name == "cn" && primary:
		problems[name] = p.T("groups.form.primary")
	case v[name] == "" || v[name] == "FALSE":
		problems[name] = p.T("dir.form.error.required")
	case name == "cn":
		problems[name] = p.T("dir.unit.invalid")
	default:
		problems[name] = p.T("dir.form.error.invalid")
	}
	return true
}

// groupFields reads the live custom fields of groups.
func (h *Handler) groupFields(r *http.Request, p *panelPage) ([]core.DirField, error) {
	all, err := h.core.AdminDirFields(r.Context(), p.who, core.DirKindGroup)
	if err != nil {
		return nil, err
	}
	return liveFields(all), nil
}

// groupForm writes the form of a new or a changed group.
func (h *Handler) groupForm(w http.ResponseWriter, r *http.Request, base *panelPage, st groupFormState, status int) {
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	fields, err := h.groupFields(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v := st.Values
	p := dirFormPage{panelPage: base, New: st.Group == nil, Action: pathGroupNew}
	p.Error = st.Conflict
	p.current(pathGroupList)
	if p.New {
		p.Heading, p.Lead, p.Submit = p.T("groups.form.new"), p.T("groups.form.new_lead"), p.T("groups.form.create")
		p.Crumbs = []crumb{{Href: pathGroupList, Text: p.T("groups.title")}, {Text: p.Heading}}
		p.Cancel = pathGroupList
	} else {
		g := st.Group
		p.Heading, p.Lead, p.Submit, p.Action = g.CN, p.T("groups.form.change_lead"), p.T("dir.form.save"), pathGroupEdit
		p.ID, p.Rev, p.Modified = g.ID, g.Version, g.Modified.Format(time.RFC3339Nano)
		p.Crumbs = []crumb{{Href: pathGroupList, Text: p.T("groups.title")}, {Href: groupHref(g.ID, 1, ""), Text: g.CN},
			{Text: p.T("dir.form.change")}}
		p.Cancel = groupHref(g.ID, 1, "")
	}
	p.Title = p.Heading + " · " + p.T("brand.name")
	f := func(name, label, hint, typ string) formFieldView {
		return formFieldView{ID: name, Label: label, Hint: hint, Value: v[name], Error: st.Errors[name], Type: typ}
	}
	unitHint, nameHint := p.T("dir.form.unit_hint"), p.T("groups.form.name_hint")
	if !p.New {
		unitHint, nameHint = p.T("dir.form.dn_hint"), p.T("dir.form.dn_hint")
	}
	unit := f("unit", p.T("dir.form.required", "label", p.T("dir.form.unit")), unitHint, "select")
	unit.Options = t.places(v["unit"], "", t.info.BaseDN)
	descr := f("descr", p.T("dir.form.descr"), "", "area")
	descr.Rows, descr.Wide = 2, true
	p.Sections = []formSectionView{{ID: "gn", Title: p.T("groups.form.group"), Fields: []formFieldView{
		unit, f("cn", p.T("dir.form.required", "label", p.T("groups.form.name")), nameHint, "text"),
		f("gidn", p.T("groups.gid"), p.T("dir.form.uidn_hint"), "number"), descr,
	}}}
	if len(fields) > 0 {
		other := formSectionView{ID: "ot", Title: p.T("dir.form.extra")}
		for i := range fields {
			other.Fields = append(other.Fields, p.customField(&fields[i], v, st.Errors))
		}
		p.Sections = append(p.Sections, other)
	}
	p.focusFirstError(st.Errors)
	if p.Alert != nil {
		key := "groups.form.not_saved"
		if p.New {
			key = "groups.form.not_created"
		}
		p.Alert = splitOf(p.T(key, "field", slot), p.Alert.Value, p.Alert.Href)
	}
	h.render.Render(w, status, "dir_user_form", p)
}

// groupsUnit is the unit a new group is placed in by default: the unit
// named groups at the top level, if there is one.
func groupsUnit(t *dirTree) string {
	for _, u := range t.roots {
		if strings.EqualFold(u.ou.Name, "groups") {
			return u.ou.ID
		}
	}
	return ""
}

func (h *Handler) groupNewForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	in := r.URL.Query()
	unit := in.Get("unit")
	if !idOK(unit) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	if _, given := in["unit"]; !given {
		t, err := h.tree(r, p)
		if err != nil {
			h.refused(w, r, err)
			return
		}
		unit = groupsUnit(t)
	}
	h.groupForm(w, r, p, groupFormState{Values: map[string]string{"unit": unit}}, http.StatusOK)
}

func (h *Handler) groupCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	fields, err := h.groupFields(r, p)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v, ok := readGroupValues(r, fields)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	in, problems := groupInput(p, v, fields, true)
	if len(problems) > 0 {
		h.groupForm(w, r, p, groupFormState{Values: v, Errors: problems}, http.StatusUnprocessableEntity)
		return
	}
	var created core.DirGroup
	switch h.run(w, r, p, pathGroupList, func() error {
		var err error
		created, err = h.core.AdminDirGroupCreate(r.Context(), p.who, in)
		if groupRefusal(p, err, v, fields, false, problems) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(groupHref(created.ID, 1, ""), "group-created"))
	case invalid:
		if len(problems) == 0 {
			problems["cn"] = p.T("dir.form.error.invalid")
		}
		h.groupForm(w, r, p, groupFormState{Values: v, Errors: problems}, http.StatusUnprocessableEntity)
	case answered:
	}
}

func (h *Handler) groupEditForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	card, err := h.core.AdminDirGroup(r.Context(), p.who, id, 1)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if card.Deleted != nil {
		web.Redirect(w, groupHref(id, 1, ""))
		return
	}
	fields, err := h.groupFields(r, p)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	h.groupForm(w, r, p, groupFormState{Group: &card, Values: groupValues(&card, fields)}, http.StatusOK)
}

func (h *Handler) groupSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	id, version, modified, ok := saveForm(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	card, fields, err := h.groupWithFields(r, p, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v, ok := readGroupValues(r, fields)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	// The form shows the version it was read at; a newer one is named
	// when the save is refused.
	shown := card
	shown.Version, shown.Modified = *version, modified
	st := groupFormState{Group: &shown, Values: v, Errors: map[string]string{}}
	if r.PostForm.Get("back") != "" {
		h.groupForm(w, r, p, st, http.StatusOK)
		return
	}
	in, problems := groupInput(p, v, fields, false)
	if len(problems) > 0 {
		st.Errors = problems
		h.groupForm(w, r, p, st, http.StatusUnprocessableEntity)
		return
	}
	if (v["cn"] != card.CN || v["unit"] != card.Parent) && r.PostForm.Get("dn") == "" {
		h.groupDNCheck(w, r, p, &card, v, fields)
		return
	}
	primary, err := h.primaryGroup(r, p, card.CN)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	in.Version = version
	var conflict bool
	switch h.run(w, r, p, groupHref(id, 1, ""), func() error {
		_, err := h.core.AdminDirGroupUpdate(r.Context(), p.who, id, in)
		var e *core.Error
		conflict = errors.As(err, &e) && e.Code == "changed"
		if conflict || groupRefusal(p, err, v, fields, primary, st.Errors) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(groupHref(id, 1, ""), "group-saved"))
	case invalid:
		if conflict {
			h.groupConflict(w, r, p, id, v, modified, fields)
			return
		}
		if len(st.Errors) == 0 {
			st.Errors["cn"] = p.T("dir.form.error.invalid")
		}
		h.groupForm(w, r, p, st, http.StatusUnprocessableEntity)
	case answered:
	}
}

// groupWithFields reads a group and the live custom fields of groups.
func (h *Handler) groupWithFields(r *http.Request, p *panelPage, id string) (core.DirGroupCard, []core.DirField, error) {
	fields, err := h.groupFields(r, p)
	if err != nil {
		return core.DirGroupCard{}, nil, err
	}
	card, err := h.core.AdminDirGroup(r.Context(), p.who, id, 1)
	return card, fields, err
}

// primaryGroup reports whether a group is the one every user is in by
// the configuration.
func (h *Handler) primaryGroup(r *http.Request, p *panelPage, cn string) (bool, error) {
	info, err := h.core.AdminDirInfo(r.Context(), p.who)
	if err != nil {
		return false, err
	}
	return info.Posix.Enabled && strings.EqualFold(cn, info.Posix.PrimaryGroup), nil
}

// groupConflict shows the form again after another administrator changed
// the group: the values of the form are kept, the fields changed since
// the form was read are named, and the next save goes through.
func (h *Handler) groupConflict(w http.ResponseWriter, r *http.Request, p *panelPage, id string, v map[string]string, since time.Time, fields []core.DirField) {
	card, err := h.core.AdminDirGroup(r.Context(), p.who, id, 1)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	var attrs []string
	for _, c := range card.History {
		if c.At.After(since) {
			attrs = append(attrs, c.Fields...)
		}
	}
	names := groupLabels(p, attrs, fields)
	msg := p.T("groups.form.conflict_unknown")
	if len(names) > 0 {
		msg = p.T("groups.form.conflict", "fields", strings.Join(names, ", "))
	}
	h.groupForm(w, r, p, groupFormState{Group: &card, Values: v, Conflict: msg}, http.StatusConflict)
}

// groupDNCheck shows the change of the DN of a group before it is saved.
func (h *Handler) groupDNCheck(w http.ResponseWriter, r *http.Request, base *panelPage, g *core.DirGroupCard, v map[string]string, fields []core.DirField) {
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if _, ok := t.byID[v["unit"]]; v["unit"] != "" && !ok {
		h.groupForm(w, r, base, groupFormState{Group: g, Values: v, Errors: map[string]string{"unit": base.T("dir.form.error.invalid")}}, http.StatusUnprocessableEntity)
		return
	}
	p := dnPage{panelPage: base, Action: pathGroupEdit, Heading: base.T("dir.dn.heading", "name", g.CN), Text: base.T("groups.dn.text"),
		OldDN: g.DN, NewDN: "cn=" + v["cn"] + "," + t.dn(v["unit"])}
	p.current(pathGroupList)
	p.Title = p.T("dir.dn.title") + " · " + p.T("brand.name")
	p.Crumbs = []crumb{{Href: pathGroupList, Text: p.T("groups.title")}, {Href: groupHref(g.ID, 1, ""), Text: g.CN}, {Text: p.T("dir.form.change")}}
	cur := groupValues(g, fields)
	var attrs []string
	for _, f := range groupAttrs {
		if f.name != "unit" && f.name != "cn" && cur[f.name] != v[f.name] {
			attrs = append(attrs, f.attr)
		}
	}
	for _, f := range fields {
		if name := customPrefix + f.Name; cur[name] != v[name] {
			attrs = append(attrs, f.Name)
		}
	}
	labels := groupLabels(base, attrs, fields)
	p.Changes = strings.Join(labels, ", ")
	names := make([]string, 0, len(r.PostForm))
	for name := range r.PostForm {
		if name != "csrf" && name != "dn" && name != "back" && name != "otp" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range r.PostForm[name] {
			p.Fields = append(p.Fields, hiddenField{Name: name, Value: value})
		}
	}
	h.render.Render(w, http.StatusOK, "dir_user_dn", p)
}

// groupLabels names the attributes of a group in the language of the
// page, each once.
func groupLabels(p *panelPage, attrs []string, fields []core.DirField) []string {
	out := make([]string, 0, len(attrs))
	seen := map[string]bool{}
	for _, a := range attrs {
		label := ""
		if k, ok := groupHistoryKeys[a]; ok {
			label = p.T(k)
		} else if l := attrLabels(p, []string{a}, fields); len(l) > 0 {
			label = l[0]
		}
		if label != "" && !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	return out
}

// groupNewHref is the address of the form of a new group in a unit.
func groupNewHref(unit string) string {
	return pathGroupNew + "?" + url.Values{"unit": {unit}}.Encode()
}
