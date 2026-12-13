package admin

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the pages and forms of the custom fields of the own directory
// (standalone, SPEC §25.5, §25.8).
const (
	pathFieldList    = "/fields"
	pathFieldPage    = "/fields/field"
	pathFieldNew     = "/fields/new"
	pathFieldDelete  = "/fields/delete"
	pathFieldRestore = "/fields/restore"
	// maxLabel bounds a label of a field in a form.
	maxLabel = 256
)

func (h *Handler) fieldRoutes() {
	h.mux.HandleFunc("GET "+pathFieldList, h.fieldList)
	h.mux.HandleFunc("GET "+pathFieldNew, h.fieldNewForm)
	h.mux.HandleFunc("POST "+pathFieldNew, h.fieldCreate)
	h.mux.HandleFunc("GET "+pathFieldPage, h.fieldPage)
	h.mux.HandleFunc("POST "+pathFieldPage, h.fieldSave)
	h.mux.HandleFunc("POST "+pathFieldDelete, h.fieldDelete)
	h.mux.HandleFunc("POST "+pathFieldRestore, h.fieldRestore)
}

// fieldTypes are the types of custom fields in the order of the form,
// with their names.
var fieldTypes = []struct{ value, key string }{
	{core.FieldString, "fields.type.string"}, {core.FieldText, "fields.type.text"}, {core.FieldInteger, "fields.type.integer"},
	{core.FieldBoolean, "fields.type.boolean"}, {core.FieldDate, "fields.type.date"}, {core.FieldEmail, "fields.type.email"},
	{core.FieldPhone, "fields.type.phone"}, {core.FieldURL, "fields.type.url"},
}

// typeName names the type of a field.
func typeName(p *panelPage, typ string) string {
	for _, t := range fieldTypes {
		if t.value == typ {
			return p.T(t.key)
		}
	}
	return typ
}

// fieldHref writes the address of the page of a field.
func fieldHref(name, open string) string {
	v := url.Values{"name": {name}}
	if open != "" {
		v.Set("open", open)
	}
	return pathFieldPage + "?" + v.Encode()
}

// fieldName is the form of the name of a field: an attribute name of at
// most 64 characters, as the directory allows.
var fieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)

// nameOK reports a name of a field the pages may use.
func nameOK(name string) bool { return fieldName.MatchString(name) }

// fieldRowView is one field of the list.
type fieldRowView struct {
	Label, Name, Type string
	Props             []string
	Entries           string
	Href, ChangeLabel string
	// Deleted and Kept describe a deleted field.
	Deleted, DeletedISO, Kept string
	RestoreLabel              string
}

// fieldListPage is the data of the list of fields.
type fieldListPage struct {
	*panelPage
	NewHref string
	Users   []fieldRowView
	Groups  []fieldRowView
	Deleted []fieldRowView
}

// entriesText fills the plural text prefix+"users" or prefix+"groups" by
// the kind of the entries.
func entriesText(p *panelPage, prefix, kind string, n int) string {
	key := prefix + "users"
	if kind == core.DirKindGroup {
		key = prefix + "groups"
	}
	return p.N(key, n, "count", p.Num(n))
}

func (h *Handler) fieldList(w http.ResponseWriter, r *http.Request) {
	base, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	h.fieldListPage(w, r, base, "", http.StatusOK)
}

// fieldListPage writes the list of fields; problem is a refusal of a
// restore.
func (h *Handler) fieldListPage(w http.ResponseWriter, r *http.Request, base *panelPage, problem string, status int) {
	p := fieldListPage{panelPage: base}
	p.Error = problem
	p.Title = p.T("fields.title") + " · " + p.T("brand.name")
	if p.Admin() {
		p.NewHref = pathFieldNew
	}
	cat := p.Catalog()
	for _, kind := range []string{core.DirKindUser, core.DirKindGroup} {
		fields, err := h.core.AdminDirFields(r.Context(), base.who, kind)
		if err != nil {
			h.refused(w, r, err)
			return
		}
		for i := range fields {
			f := &fields[i]
			v := fieldRowView{Label: fieldLabel(p.Lang, f), Name: f.Name}
			if f.Deleted != nil {
				v.Deleted, v.DeletedISO = cat.Day(*f.Deleted, p.Now), f.Deleted.UTC().Format("2006-01-02T15:04:05Z")
				v.Kept = entriesText(base, "fields.kept.", kind, f.Entries)
				v.RestoreLabel = p.T("fields.restore_label", "name", v.Label)
				p.Deleted = append(p.Deleted, v)
				continue
			}
			v.Type, v.Props, v.Entries = typeName(base, f.Type), fieldProps(base, f), p.Num(f.Entries)
			if p.Admin() {
				v.Href, v.ChangeLabel = fieldHref(f.Name, ""), p.T("fields.change_label", "name", v.Label)
			}
			if kind == core.DirKindUser {
				p.Users = append(p.Users, v)
			} else {
				p.Groups = append(p.Groups, v)
			}
		}
	}
	for _, list := range [][]fieldRowView{p.Users, p.Groups, p.Deleted} {
		sort.SliceStable(list, func(i, j int) bool { return strings.ToLower(list[i].Label) < strings.ToLower(list[j].Label) })
	}
	h.render.Render(w, status, "fields", &p)
}

// fieldProps names the properties of a field.
func fieldProps(p *panelPage, f *core.DirField) []string {
	var out []string
	for _, b := range []struct {
		on  bool
		key string
	}{{f.Multi, "fields.multi"}, {f.Required, "fields.required"}, {f.Unique, "fields.unique"}, {f.Personal, "fields.personal"},
		{f.SelfService, "fields.self"}} {
		if b.on {
			out = append(out, p.T(b.key))
		}
	}
	return out
}

// fieldState is what the form of a field shows besides its definition.
type fieldState struct {
	// Field is the field a change is about; nil for a new one.
	Field  *core.DirField
	Values map[string]string
	Errors map[string]string
	// Conflict is the message of a change another administrator made.
	Conflict string
	// Open and CodeError are the form of the deletion.
	Open, CodeError string
}

// fieldFormPage is the data of the form of a field.
type fieldFormPage struct {
	*panelPage
	fieldState
	New     bool
	Crumbs  []crumb
	Heading string
	Action  string
	// Kind names who the field is for; Name is its attribute.
	Kind, Name string
	Rev        int64
	Types      []option
	TypeHint   string
	Checks     []formFieldView
	Alert      *splitView
	Submit     string
	Cancel     string
	Href       string
	// Deletion of a field.
	DeleteText string
	Confirm    string
	Entries    int
}

// fieldValues returns the values of a field as the form shows them.
func fieldValues(f *core.DirField) map[string]string {
	v := map[string]string{"kind": f.Kind, "name": f.Name, "len": f.Labels.EN, "luk": f.Labels.UK, "type": f.Type}
	if f.MaxLength > 0 {
		v["max"] = strconv.Itoa(f.MaxLength)
	}
	for name, on := range map[string]bool{"multi": f.Multi, "required": f.Required, "unique": f.Unique, "personal": f.Personal, "self": f.SelfService} {
		if on {
			v[name] = "on"
		}
	}
	return v
}

// readFieldValues reads the form of a field; false for a form the page
// never sends.
func readFieldValues(r *http.Request) (map[string]string, bool) {
	v := map[string]string{}
	for _, name := range []string{"kind", "name", "len", "luk", "type", "max"} {
		value := strings.TrimSpace(r.PostForm.Get(name))
		if len(value) > maxLabel {
			return nil, false
		}
		v[name] = value
	}
	for _, name := range []string{"multi", "required", "unique", "personal", "self"} {
		if r.PostForm.Get(name) != "" {
			v[name] = "on"
		}
	}
	return v, true
}

// fieldInput turns the values of the form into a definition.
func fieldInput(p *panelPage, v map[string]string, created bool) (core.DirFieldInput, map[string]string) {
	problems := map[string]string{}
	str := func(name string) *string { s := v[name]; return &s }
	flag := func(name string) *bool { b := v[name] != ""; return &b }
	in := core.DirFieldInput{Labels: &core.DirLabels{EN: v["len"], UK: v["luk"]}, Type: str("type"),
		Multi: flag("multi"), Required: flag("required"), Unique: flag("unique"), Personal: flag("personal")}
	// Only a field of users is changed by the user; the form of a field
	// of groups has no such choice.
	if v["kind"] == core.DirKindUser {
		in.SelfService = flag("self")
	}
	if created {
		in.Name, in.Kind = str("name"), str("kind")
		if v["name"] == "" {
			problems["name"] = p.T("dir.form.error.required")
		}
		if v["kind"] != core.DirKindUser && v["kind"] != core.DirKindGroup {
			problems["kind"] = p.T("dir.form.error.invalid")
		}
	}
	for _, name := range []string{"len", "luk"} {
		if v[name] == "" {
			problems[name] = p.T("dir.form.error.required")
		}
	}
	known := false
	for _, t := range fieldTypes {
		known = known || t.value == v["type"]
	}
	if !known {
		problems["type"] = p.T("dir.form.error.invalid")
	}
	n := 0
	if v["max"] != "" {
		var err error
		if n, err = strconv.Atoi(v["max"]); err != nil || n < 1 {
			problems["max"] = p.T("dir.form.error.invalid")
		}
	}
	in.MaxLength = &n
	return in, problems
}

// fieldFormNames are the names of the form for the attributes of a
// definition the core names in a refusal.
var fieldFormNames = map[string]string{
	"name": "name", "kind": "kind", "labels.en": "len", "labels.uk": "luk", "type": "type", "max_length": "max",
	"multi": "multi", "required": "required", "unique": "unique", "personal": "personal", "self_service": "self",
}

// fieldRefusal reads a refusal of a save into the problems of the form;
// false for a refusal the form does not explain.
func fieldRefusal(p *panelPage, err error, kind string, problems map[string]string) bool {
	var e *core.Error
	if !errors.As(err, &e) || (e.Code != "exists" && e.Code != "invalid" && e.Code != "conflict") {
		return false
	}
	name, ok := fieldFormNames[e.Field]
	if !ok {
		name = "name"
	}
	n := 0
	if e.Count != nil {
		n = *e.Count
	}
	switch {
	case e.Code == "exists" && strings.Contains(e.Message, "deleted"):
		problems[name] = p.T("fields.error.deleted_name")
	case e.Code == "exists":
		problems[name] = p.T("fields.error.name_taken")
	case e.Code == "conflict":
		problems[name] = entriesText(p, "fields.conflict."+name+".", kind, n)
	case name == "name" && strings.Contains(e.Message, "built-in"):
		problems[name] = p.T("fields.error.builtin")
	case name == "max":
		problems[name] = p.T("fields.error.max")
	case name == "multi":
		problems[name] = p.T("fields.error.multi")
	default:
		problems[name] = p.T("dir.form.error.invalid")
	}
	return true
}

// fieldForm writes the form of a new or a changed field.
func (h *Handler) fieldForm(w http.ResponseWriter, _ *http.Request, base *panelPage, st fieldState, status int) {
	v := st.Values
	p := fieldFormPage{panelPage: base, fieldState: st, New: st.Field == nil, Action: pathFieldNew}
	p.Error = st.Conflict
	p.current(pathFieldList)
	if p.New {
		p.Heading, p.Submit = p.T("fields.new"), p.T("fields.create")
		p.Cancel = pathFieldList
	} else {
		f := st.Field
		p.Heading, p.Submit, p.Action = fieldLabel(p.Lang, f), p.T("dir.form.save"), pathFieldPage
		p.Name, p.Rev, p.Entries, p.Href = f.Name, f.Version, f.Entries, fieldHref(f.Name, "")
		p.Kind = p.T("fields.for_users")
		if f.Kind == core.DirKindGroup {
			p.Kind = p.T("fields.for_groups")
		}
		p.Cancel = pathFieldList
		if f.Entries > 0 {
			p.TypeHint = entriesText(base, "fields.type_hint.", f.Kind, f.Entries)
			p.DeleteText = entriesText(base, "fields.delete_text.", f.Kind, f.Entries)
		} else {
			p.DeleteText = p.T("fields.delete_empty")
		}
		p.Confirm = p.T("fields.delete_confirm", "name", p.Heading)
		if p.Open != openDelete {
			p.Open = ""
		}
	}
	p.Crumbs = []crumb{{Href: pathFieldList, Text: p.T("fields.title")}, {Text: p.Heading}}
	p.Title = p.Heading + " · " + p.T("brand.name")
	for _, t := range fieldTypes {
		p.Types = append(p.Types, option{Value: t.value, Text: p.T(t.key), Selected: t.value == v["type"]})
	}
	for _, c := range []struct{ name, label, hint string }{
		{"multi", "fields.multi", "fields.multi_hint"}, {"required", "fields.required", "fields.required_hint"},
		{"unique", "fields.unique", "fields.unique_hint"}, {"personal", "fields.personal", "fields.personal_hint"},
		{"self", "fields.self", "fields.self_hint"},
	} {
		if c.name == "self" && v["kind"] != core.DirKindUser {
			continue
		}
		p.Checks = append(p.Checks, formFieldView{ID: c.name, Label: p.T(c.label), Hint: p.T(c.hint), Error: st.Errors[c.name],
			Checked: v[c.name] != "", Type: "check"})
	}
	for _, name := range []string{"kind", "name", "len", "luk", "type", "max", "multi", "required", "unique", "personal", "self"} {
		if msg := st.Errors[name]; msg != "" {
			key := "fields.not_saved"
			if p.New {
				key = "fields.not_created"
			}
			p.Alert = splitOf(p.T(key, "field", slot), p.fieldName(name), "#"+name)
			for i := range p.Checks {
				p.Checks[i].Focus = p.Checks[i].ID == name
			}
			break
		}
	}
	h.render.Render(w, status, "field", &p)
}

// fieldName names a field of the form of a field.
func (p *fieldFormPage) fieldName(name string) string {
	keys := map[string]string{"kind": "fields.for", "name": "fields.name", "len": "fields.label_en", "luk": "fields.label_uk",
		"type": "fields.type_label", "max": "fields.max", "multi": "fields.multi", "required": "fields.required",
		"unique": "fields.unique", "personal": "fields.personal", "self": "fields.self"}
	return p.T(keys[name])
}

// FirstError is the field the cursor starts in.
func (p *fieldFormPage) FirstError() string {
	if p.Alert == nil {
		return ""
	}
	return strings.TrimPrefix(p.Alert.Href, "#")
}

func (h *Handler) fieldNewForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = core.DirKindUser
	}
	if kind != core.DirKindUser && kind != core.DirKindGroup {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.fieldForm(w, r, p, fieldState{Values: map[string]string{"kind": kind, "type": core.FieldString, "personal": "on"}}, http.StatusOK)
}

func (h *Handler) fieldCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	v, ok := readFieldValues(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	in, problems := fieldInput(p, v, true)
	if len(problems) > 0 {
		h.fieldForm(w, r, p, fieldState{Values: v, Errors: problems}, http.StatusUnprocessableEntity)
		return
	}
	switch h.run(w, r, p, pathFieldList, func() error {
		_, err := h.core.AdminDirFieldCreate(r.Context(), p.who, in)
		if fieldRefusal(p, err, v["kind"], problems) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathFieldList, "field-created"))
	case invalid:
		if len(problems) == 0 {
			problems["name"] = p.T("dir.form.error.invalid")
		}
		h.fieldForm(w, r, p, fieldState{Values: v, Errors: problems}, http.StatusUnprocessableEntity)
	case answered:
	}
}

// fieldOpen are the forms of the page of a field shown open.
var fieldOpen = map[string]bool{openDelete: true}

func (h *Handler) fieldPage(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	in := r.URL.Query()
	name, open := in.Get("name"), in.Get("open")
	if !nameOK(name) || (open != "" && !fieldOpen[open]) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	f, err := h.core.AdminDirField(r.Context(), p.who, name)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if f.Deleted != nil {
		web.Redirect(w, pathFieldList)
		return
	}
	h.fieldForm(w, r, p, fieldState{Field: &f, Values: fieldValues(&f), Open: open}, http.StatusOK)
}

// fieldConfirmPage asks to confirm a new type of a field with values.
type fieldConfirmPage struct {
	*panelPage
	Crumbs   []crumb
	Heading  string
	Text     string
	TypeNow  string
	TypeNext string
	Label    string
	Count    string
	Submit   string
	Confirm  int
	Fields   []hiddenField
}

func (h *Handler) fieldSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	name := r.PostForm.Get("name")
	version, versionOK := versionField(r)
	v, valuesOK := readFieldValues(r)
	if !nameOK(name) || !versionOK || !valuesOK {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	f, err := h.core.AdminDirField(r.Context(), p.who, name)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	// The kind does not change and the form does not send it: the stored
	// one decides which checks the field has.
	v["kind"] = f.Kind
	shown := f
	shown.Version = *version
	st := fieldState{Field: &shown, Values: v, Errors: map[string]string{}}
	if r.PostForm.Get("back") != "" {
		h.fieldForm(w, r, p, st, http.StatusOK)
		return
	}
	in, problems := fieldInput(p, v, false)
	if len(problems) > 0 {
		st.Errors = problems
		h.fieldForm(w, r, p, st, http.StatusUnprocessableEntity)
		return
	}
	in.Version = version
	confirm, confirmOK := confirmField(r)
	if !confirmOK {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	in.Confirm = confirm
	var refusal fieldSaveRefusal
	switch h.run(w, r, p, fieldHref(name, ""), func() error {
		_, err := h.core.AdminDirFieldUpdate(r.Context(), p.who, name, in)
		if refusal.read(p, err, f.Kind, st.Errors) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathFieldList, "field-saved"))
	case invalid:
		h.fieldSaveRefused(w, r, p, &f, st, refusal)
	case answered:
	}
}

// confirmField reads the number of values a new type was confirmed for;
// nil without one, false for a number the page never sends.
func confirmField(r *http.Request) (*int, bool) {
	c := r.PostForm.Get("confirm")
	if c == "" {
		return nil, true
	}
	n, err := strconv.Atoi(c)
	return &n, err == nil && n >= 0
}

// fieldSaveRefusal is what a refused change of a field needs: a change
// another administrator made, or the number of values a new type checks.
type fieldSaveRefusal struct {
	conflict bool
	ask      *int
}

// read classifies a refusal; false for one the form does not explain.
func (s *fieldSaveRefusal) read(p *panelPage, err error, kind string, problems map[string]string) bool {
	var e *core.Error
	switch {
	case errors.As(err, &e) && e.Code == "changed":
		s.conflict = true
	case errors.As(err, &e) && e.Code == "confirm" && e.Count != nil:
		s.ask = e.Count
	default:
		return fieldRefusal(p, err, kind, problems)
	}
	return true
}

// fieldSaveRefused shows the form of a field again after a refused save,
// or the confirmation of a new type.
func (h *Handler) fieldSaveRefused(w http.ResponseWriter, r *http.Request, p *panelPage, f *core.DirField, st fieldState, refusal fieldSaveRefusal) {
	switch {
	case refusal.conflict:
		fresh, err := h.core.AdminDirField(r.Context(), p.who, f.Name)
		if err != nil {
			h.refused(w, r, err)
			return
		}
		h.fieldForm(w, r, p, fieldState{Field: &fresh, Values: st.Values, Conflict: p.T("fields.edit_conflict")}, http.StatusConflict)
	case refusal.ask != nil:
		h.fieldConfirm(w, r, p, f, st.Values, *refusal.ask)
	default:
		if len(st.Errors) == 0 {
			st.Errors["type"] = p.T("dir.form.error.invalid")
		}
		h.fieldForm(w, r, p, st, http.StatusUnprocessableEntity)
	}
}

// fieldConfirm shows what a new type of a field with values checks
// before it is saved.
func (h *Handler) fieldConfirm(w http.ResponseWriter, r *http.Request, base *panelPage, f *core.DirField, v map[string]string, n int) {
	label := fieldLabel(base.Lang, f)
	p := fieldConfirmPage{panelPage: base, Heading: entriesText(base, "fields.confirm.heading.", f.Kind, n), Text: base.T("fields.confirm.text"),
		TypeNow: typeName(base, f.Type), TypeNext: typeName(base, v["type"]), Count: base.Num(n), Confirm: n,
		Submit: entriesText(base, "fields.confirm.submit.", f.Kind, n), Label: base.T("fields.confirm.count_users")}
	if f.Kind == core.DirKindGroup {
		p.Label = base.T("fields.confirm.count_groups")
	}
	p.current(pathFieldList)
	p.Title = p.T("fields.confirm.title") + " · " + p.T("brand.name")
	p.Crumbs = []crumb{{Href: pathFieldList, Text: p.T("fields.title")}, {Href: fieldHref(f.Name, ""), Text: label}, {Text: p.T("dir.form.change")}}
	names := make([]string, 0, len(r.PostForm))
	for name := range r.PostForm {
		if name != "csrf" && name != "confirm" && name != "back" && name != "otp" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range r.PostForm[name] {
			p.Fields = append(p.Fields, hiddenField{Name: name, Value: value})
		}
	}
	h.render.Render(w, http.StatusOK, "field_confirm", p)
}

func (h *Handler) fieldDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	name := r.PostForm.Get("name")
	n, err := strconv.Atoi(r.PostForm.Get("confirm"))
	if !nameOK(name) || err != nil || n < 0 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	again := func(st fieldState, status int) {
		f, err := h.core.AdminDirField(r.Context(), p.who, name)
		if err != nil {
			h.refused(w, r, err)
			return
		}
		st.Field, st.Values, st.Open = &f, fieldValues(&f), openDelete
		h.fieldForm(w, r, p, st, status)
	}
	code, codeOK := codeField(r)
	if !codeOK {
		p.Timer = nil
		again(fieldState{CodeError: p.T("dir.code.refused")}, http.StatusForbidden)
		return
	}
	var confirm *int
	if n > 0 {
		confirm = &n
	}
	_, err = h.core.AdminDirFieldDelete(r.Context(), p.who, name, confirm, code)
	if err == nil {
		web.Redirect(w, withNotice(pathFieldList, "field-deleted"))
		return
	}
	if msg := codeRefusal(p, err); msg != "" {
		again(fieldState{CodeError: msg}, http.StatusForbidden)
		return
	}
	var e *core.Error
	switch {
	case errors.As(err, &e) && e.Code == "confirm":
		// The number of values changed since the page was shown: the
		// page shows the new one.
		again(fieldState{Conflict: p.T("fields.delete_changed")}, http.StatusConflict)
	default:
		h.dirRefused(w, r, fieldHref(name, ""), err)
	}
}

func (h *Handler) fieldRestore(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	name := r.PostForm.Get("name")
	if !nameOK(name) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	var msg string
	switch h.run(w, r, p, pathFieldList, func() error {
		_, err := h.core.AdminDirFieldRestore(r.Context(), p.who, name)
		var e *core.Error
		if errors.As(err, &e) && e.Code == "conflict" && e.Count != nil && (e.Field == "required" || e.Field == "unique") {
			f, ferr := h.core.AdminDirField(r.Context(), p.who, name)
			if ferr != nil {
				return ferr
			}
			msg = entriesText(p, "fields.restore_refused."+e.Field+".", f.Kind, *e.Count)
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathFieldList, "field-restored"))
	case invalid:
		if msg == "" {
			h.Fail(w, r, http.StatusBadRequest)
			return
		}
		h.fieldListPage(w, r, p, msg, http.StatusConflict)
	case answered:
	}
}

// fieldTable is one table of fields of the list.
type fieldTable struct {
	*panelPage
	Rows []fieldRowView
}

// FieldTable joins the rows of a table with the page for the template.
func (p *fieldListPage) FieldTable(rows []fieldRowView) fieldTable {
	return fieldTable{panelPage: p.panelPage, Rows: rows}
}

// Text describes a label field of the form of a field.
func (p *fieldFormPage) Text(id, key string) formFieldView {
	return formFieldView{ID: id, Label: p.T("dir.form.required", "label", p.T(key)), Hint: p.T("fields.label_hint"),
		Value: p.Values[id], Error: p.Errors[id], Focus: p.FirstError() == id}
}
