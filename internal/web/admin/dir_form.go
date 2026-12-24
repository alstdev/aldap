package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// formAttrs are the names of the fixed fields of the form of a user with
// the attributes they set.
var formAttrs = []struct{ name, attr string }{
	{"unit", "parent"}, {"uid", "uid"}, {"mail", "mail"}, {"given", "givenName"}, {"sn", "sn"}, {"cn", "cn"},
	{"display", "displayName"}, {"dob", "dateOfBirth"}, {"phones", "telephoneNumber"}, {"mobiles", "mobile"}, {"title", "title"},
	{"dept", "departmentNumber"}, {"org", "o"}, {"emp", "employeeNumber"}, {"lang", "preferredLanguage"},
	{"descr", "description"}, {"state", "disabled"}, {"until", "expires"}, {"uidn", "uidNumber"},
	{"home", "homeDirectory"}, {"shell", "loginShell"},
}

// formLines are the fields that take one value per line.
var formLines = map[string]bool{"phones": true, "mobiles": true}

const (
	// maxFormValue bounds one value of the form of a user.
	maxFormValue = 16 << 10
	// customPrefix starts the names of the custom fields in the form.
	customPrefix = "f-"
	// codeLowNumber refuses a number of Linux that only an administrator
	// sets.
	codeLowNumber = "low_number"
	// stateDisabled is the value of the state of a disabled user.
	stateDisabled = "disabled"
)

// formName returns the name of the field of the form that sets an
// attribute.
func formName(attr string, fields []core.DirField) string {
	for _, f := range formAttrs {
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

// liveFields are the custom fields of users that are not deleted.
func liveFields(fields []core.DirField) []core.DirField {
	out := make([]core.DirField, 0, len(fields))
	for _, f := range fields {
		if f.Deleted == nil {
			out = append(out, f)
		}
	}
	return out
}

// valuesOf returns the values of a user as the form shows them.
func valuesOf(u *core.DirUser, fields []core.DirField) map[string]string {
	v := map[string]string{
		"unit": u.Parent, "uid": u.UID, "mail": u.Mail, "given": u.GivenName, "sn": u.SN, "cn": u.CN,
		"display": u.DisplayName, "dob": u.DateOfBirth, "phones": strings.Join(u.TelephoneNumber, "\n"), "mobiles": strings.Join(u.Mobile, "\n"),
		"title": u.Title, "dept": u.DepartmentNumber, "org": u.O, "emp": u.EmployeeNumber, "lang": u.PreferredLanguage,
		"descr": u.Description, "state": "enabled", "home": u.HomeDirectory, "shell": u.LoginShell,
	}
	if u.Disabled {
		v["state"] = stateDisabled
	}
	if u.Expires != nil {
		v["until"] = dateValue(*u.Expires)
	}
	if u.UIDNumber != 0 {
		v["uidn"] = strconv.FormatInt(u.UIDNumber, 10)
	}
	customValues(u.Fields, fields, v)
	return v
}

// customValues puts the values of custom fields into v as a form shows
// them.
func customValues(values map[string][]string, fields []core.DirField, v map[string]string) {
	for _, f := range fields {
		vals := values[f.Name]
		if f.Type == core.FieldBoolean {
			if len(vals) > 0 && strings.EqualFold(vals[0], "TRUE") {
				v[customPrefix+f.Name] = "TRUE"
			}
			continue
		}
		v[customPrefix+f.Name] = strings.Join(vals, "\n")
	}
}

// readValues reads the values of the form of a user; false for a form
// the page never sends.
func readValues(r *http.Request, fields []core.DirField) (map[string]string, bool) {
	v := map[string]string{}
	read := func(name string) bool {
		value := strings.ReplaceAll(r.PostForm.Get(name), "\r\n", "\n")
		if len(value) > maxFormValue {
			return false
		}
		v[name] = strings.TrimSpace(value)
		return true
	}
	for _, f := range formAttrs {
		if !read(f.name) {
			return nil, false
		}
	}
	if v["state"] != stateDisabled {
		v["state"] = "enabled"
	}
	if !idOK(v["unit"]) || !readCustom(r, fields, v) {
		return nil, false
	}
	return v, true
}

// readCustom reads the values of the custom fields of a form into v;
// false for a value the page never sends.
func readCustom(r *http.Request, fields []core.DirField, v map[string]string) bool {
	for _, f := range fields {
		name := customPrefix + f.Name
		if f.Type == core.FieldBoolean {
			if r.PostForm.Get(name) != "" {
				v[name] = "TRUE"
			}
			continue
		}
		value := strings.ReplaceAll(r.PostForm.Get(name), "\r\n", "\n")
		if len(value) > maxFormValue {
			return false
		}
		v[name] = strings.TrimSpace(value)
	}
	return true
}

// lines splits the value of a field with one value per line.
func lines(v string) []string {
	out := []string{}
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// userInput turns the values of the form into a change of a user. The
// panel checks what it has to convert; everything else is the core's.
func userInput(p *panelPage, v map[string]string, fields []core.DirField, posix, created bool) (core.DirUserInput, map[string]string) {
	str := func(name string) *string { s := v[name]; return &s }
	list := func(name string) *[]string { l := lines(v[name]); return &l }
	in := core.DirUserInput{
		Parent: str("unit"), UID: str("uid"), Mail: str("mail"), GivenName: str("given"), SN: str("sn"), CN: str("cn"),
		DisplayName: str("display"), DateOfBirth: str("dob"), TelephoneNumber: list("phones"), Mobile: list("mobiles"), Title: str("title"),
		DepartmentNumber: str("dept"), O: str("org"), EmployeeNumber: str("emp"), PreferredLanguage: str("lang"),
		Description: str("descr"),
	}
	if !p.Admin() {
		in.DateOfBirth = nil
	}
	disabled := v["state"] == stateDisabled
	in.Disabled = &disabled
	problems := map[string]string{}
	expires := ""
	if v["until"] != "" {
		if t, ok := endOfDay(v["until"]); ok {
			expires = t.UTC().Format(time.RFC3339)
		} else {
			problems["until"] = p.T("dir.form.error.date")
		}
	}
	in.Expires = &expires
	if posix {
		if v["uidn"] != "" {
			n, err := strconv.ParseInt(v["uidn"], 10, 64)
			if err != nil || n < 1 {
				problems["uidn"] = p.T("dir.form.error.invalid")
			}
			in.UIDNumber = &n
		}
		in.HomeDirectory, in.LoginShell = str("home"), str("shell")
	}
	in.Fields = customInput(v, fields, created)
	return in, problems
}

// customInput turns the values of the custom fields of a form into a
// change; a new entry leaves the empty ones out.
func customInput(v map[string]string, fields []core.DirField, created bool) map[string][]string {
	out := map[string][]string{}
	for _, f := range fields {
		value := v[customPrefix+f.Name]
		switch {
		case f.Type == core.FieldBoolean:
			if value == "" {
				value = "FALSE"
			}
			out[f.Name] = []string{value}
		case f.Multi:
			out[f.Name] = lines(value)
		case value != "":
			out[f.Name] = []string{value}
		default:
			out[f.Name] = []string{}
		}
		if created && len(out[f.Name]) == 0 {
			delete(out, f.Name)
		}
	}
	return out
}

// fieldError names the problem of a value the core refused.
func fieldError(p *panelPage, e *core.Error, name, value string) string {
	switch {
	case e.Code == "exists" && name == "uid":
		return p.T("dir.form.error.uid_taken")
	case e.Code == "exists" && name == "mail":
		return p.T("dir.form.error.mail_taken")
	case e.Code == "exists" && name == "uidn":
		return p.T("dir.form.error.number_taken")
	case e.Code == "exists":
		return p.T("dir.form.error.taken")
	case e.Code == codeLowNumber:
		return p.T("dir.form.error.number_low")
	case value == "" || value == "FALSE":
		return p.T("dir.form.error.required")
	case name == "dob":
		return p.T("dir.form.error.dob")
	case formLines[name] && len(lines(value)) > 10:
		return p.T("dir.form.error.lines")
	}
	return p.T("dir.form.error.invalid")
}

// formState is what the form of a user shows besides its fields.
type formState struct {
	// User is the user a change is about; nil for a new one.
	User   *core.DirUser
	Values map[string]string
	// Errors are the problems of the fields by their names.
	Errors map[string]string
	// Conflict is the message of a change another administrator made.
	Conflict string
}

// formFieldView is one field of the form of a user.
type formFieldView struct {
	ID, Label, Hint, Value, Error, Type string
	Rows, Max                           int
	Checked, Focus                      bool
	// Wide gives the field a row of its own.
	Wide    bool
	Options []option
}

// Described lists the elements that describe the field: its hint and its
// error.
func (f formFieldView) Described() string {
	var ids []string
	if f.Hint != "" {
		ids = append(ids, f.ID+"-hint")
	}
	if f.Error != "" {
		ids = append(ids, f.ID+"-error")
	}
	return strings.Join(ids, " ")
}

// formSectionView is one part of the form of a user.
type formSectionView struct {
	ID, Title, Note string
	// Access marks the part with the state of the user.
	Access bool
	Fields []formFieldView
}

// Refused reports a field of the section with an error under it. The fields
// of a row then keep their labels level; otherwise their inputs are level.
func (s formSectionView) Refused() bool {
	return slices.ContainsFunc(s.Fields, func(f formFieldView) bool { return f.Error != "" })
}

// dirFormPage is the data of the form of a user (SPEC §25.8).
type dirFormPage struct {
	*panelPage
	New     bool
	Crumbs  []crumb
	Heading string
	Lead    string
	Action  string
	ID      string
	// Rev is the version of the user the form changes.
	Rev      int64
	Modified string
	Sections []formSectionView
	Disabled bool
	// Alert names the first refused field with a link to it.
	Alert  *splitView
	Submit string
	Cancel string
}

// userForm writes the form of a new or a changed user.
func (h *Handler) userForm(w http.ResponseWriter, r *http.Request, base *panelPage, st formState, status int) {
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	all, err := h.core.AdminDirFields(r.Context(), base.who, core.DirKindUser)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	fields := liveFields(all)
	v := st.Values
	p := dirFormPage{panelPage: base, New: st.User == nil, Action: pathDirUserNew, Disabled: v["state"] == stateDisabled}
	p.Error = st.Conflict
	for i := range p.Nav {
		p.Nav[i].Current = p.Nav[i].Href == pathDir
	}
	if p.New {
		p.Heading, p.Lead, p.Submit = p.T("dir.form.new"), p.T("dir.form.new_lead"), p.T("dir.form.create")
		p.Crumbs = append(t.pageCrumbs(base, v["unit"]), crumb{Text: p.Heading})
		p.Cancel = dirHref(v["unit"], "", 1, "")
	} else {
		u := st.User
		p.Heading, p.Lead, p.Submit, p.Action = userTitle(u), p.T("dir.form.change_lead"), p.T("dir.form.save"), pathDirUserEdit
		p.ID, p.Rev, p.Modified = u.ID, u.Version, u.Modified.Format(time.RFC3339Nano)
		p.Crumbs = append(t.pageCrumbs(base, u.Parent), crumb{Href: dirUserHref(u.ID), Text: p.Heading}, crumb{Text: p.T("dir.form.change")})
		p.Cancel = dirUserHref(u.ID)
	}
	p.Title = p.Heading + " · " + p.T("brand.name")
	label := func(key string) string { return p.T(key) }
	required := func(key string) string { return p.T("dir.form.required", "label", p.T(key)) }
	f := func(name, lab, hint, typ string) formFieldView {
		return formFieldView{ID: name, Label: lab, Hint: hint, Value: v[name], Error: st.Errors[name], Type: typ}
	}
	dnHint := ""
	if !p.New {
		dnHint = p.T("dir.form.dn_hint")
	}
	pick := func(newHint string) string {
		if dnHint != "" {
			return dnHint
		}
		return p.T(newHint)
	}
	unit := f("unit", required("dir.form.unit"), pick("dir.form.unit_hint"), "select")
	unit.Options = t.places(v["unit"], "", t.info.BaseDN)
	area := func(field formFieldView) formFieldView { field.Rows = 2; return field }
	descr := area(f("descr", label("dir.form.descr"), "", "area"))
	descr.Wide = true
	p.Sections = []formSectionView{
		{ID: "acc", Title: label("dir.form.account"), Fields: []formFieldView{
			unit, f("uid", required("dir.form.uid"), pick("dir.form.uid_hint"), "text"),
			f("mail", label("dir.form.mail"), p.T("dir.form.mail_hint"), "email"),
			f("given", label("dir.form.given"), "", "text"), f("sn", required("dir.form.sn"), "", "text"),
			f("cn", label("dir.form.cn"), p.T("dir.form.cn_hint"), "text"), f("display", label("dir.form.display"), "", "text"),
		}},
		{ID: "ct", Title: label("dir.form.contacts"), Fields: []formFieldView{
			area(f("phones", label("dir.form.phones"), p.T("dir.form.lines_hint"), "area")),
			area(f("mobiles", label("dir.form.mobiles"), p.T("dir.form.lines_hint"), "area")),
		}},
		{ID: "wk", Title: label("dir.form.work"), Fields: []formFieldView{
			f("title", label("dir.form.title"), "", "text"), f("dept", label("dir.form.dept"), "", "text"),
			f("org", label("dir.form.org"), "", "text"), f("emp", label("dir.form.emp"), "", "text"),
			f("lang", label("dir.form.lang"), p.T("dir.form.lang_hint"), "text"), descr,
		}},
		{ID: "ax", Title: label("dir.form.access"), Access: true, Fields: []formFieldView{
			f("until", p.T("dir.form.optional", "label", p.T("dir.form.until")), p.T("dir.form.until_hint"), "date"),
		}},
	}
	if p.Admin() {
		// Only an administrator sets the date of birth (SPEC §25.3).
		p.Sections[0].Fields = append(p.Sections[0].Fields, f("dob", label("dir.form.dob"), p.T("dir.form.dob_hint"), "date"))
	}
	if posix := t.info.Posix; posix.Enabled {
		home := strings.ReplaceAll(posix.Home, "{uid}", "<"+p.T("dir.form.uid_placeholder")+">")
		p.Sections = append(p.Sections, formSectionView{ID: "lx", Title: label("dir.form.linux"),
			Note: p.T("dir.form.gid_note", "group", posix.PrimaryGroup), Fields: []formFieldView{
				f("uidn", label("dir.form.uidn"), p.T("dir.form.uidn_hint"), "number"),
				f("home", label("dir.form.home"), p.T("dir.form.home_hint", "template", home), "text"),
				f("shell", label("dir.form.shell"), p.T("dir.form.shell_hint", "template", posix.Shell), "text"),
			}})
	}
	if len(fields) > 0 {
		other := formSectionView{ID: "ot", Title: label("dir.form.extra")}
		for i := range fields {
			other.Fields = append(other.Fields, p.customField(&fields[i], v, st.Errors))
		}
		p.Sections = append(p.Sections, other)
	}
	p.focusFirstError(st.Errors)
	h.render.Render(w, status, "dir_user_form", p)
}

// customTypes are the kinds of input of the types of custom fields.
var customTypes = map[string]string{
	core.FieldString: "text", core.FieldText: "area", core.FieldInteger: "number", core.FieldBoolean: "check",
	core.FieldDate: "date", core.FieldEmail: "email", core.FieldPhone: "tel", core.FieldURL: "url",
}

// customField renders a custom field of the form.
func (p *dirFormPage) customField(f *core.DirField, v, errs map[string]string) formFieldView {
	name := customPrefix + f.Name
	view := formFieldView{ID: name, Label: fieldLabel(p.Lang, f), Value: v[name], Error: errs[name], Type: customTypes[f.Type], Max: f.MaxLength}
	if view.Type == "" {
		view.Type = "text"
	}
	if f.Required && f.Type != core.FieldBoolean {
		view.Label = p.T("dir.form.required", "label", view.Label)
	}
	switch {
	case view.Type == "check":
		view.Checked, view.Value = v[name] == "TRUE", ""
	case f.Multi:
		view.Type, view.Rows, view.Hint, view.Wide = "area", 2, p.T("dir.form.values_hint"), true
	case view.Type == "area":
		view.Rows, view.Wide = 3, true
	}
	return view
}

// focusFirstError marks the first refused field and names it above the
// form.
func (p *dirFormPage) focusFirstError(errs map[string]string) {
	if len(errs) == 0 {
		return
	}
	for si := range p.Sections {
		for fi := range p.Sections[si].Fields {
			f := &p.Sections[si].Fields[fi]
			if f.Error == "" {
				continue
			}
			f.Focus = true
			key := "dir.form.not_saved"
			if p.New {
				key = "dir.form.not_created"
			}
			label := p.baseLabel(f.Label)
			p.Alert = splitOf(p.T(key, "field", slot), label, "#"+f.ID)
			return
		}
	}
}

// baseLabel removes the mark of a required or an optional field from a
// label.
func (p *dirFormPage) baseLabel(label string) string {
	for _, key := range []string{"dir.form.required", "dir.form.optional"} {
		before, after := around(p.T(key, "label", slot))
		if strings.HasPrefix(label, before) && strings.HasSuffix(label, after) && len(label) >= len(before)+len(after) {
			return label[len(before) : len(label)-len(after)]
		}
	}
	return label
}

func (h *Handler) userNewForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	if !p.Operator() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	unit := r.URL.Query().Get("unit")
	if !idOK(unit) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.userForm(w, r, p, formState{Values: map[string]string{"unit": unit, "state": "enabled"}}, http.StatusOK)
}

func (h *Handler) userEditForm(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if !p.Operator() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	if id == "" || !idOK(id) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	card, err := h.core.AdminDirUser(r.Context(), p.who, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if card.Deleted != nil {
		web.Redirect(w, dirUserHref(id))
		return
	}
	fields, err := h.core.AdminDirFields(r.Context(), p.who, core.DirKindUser)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	h.userForm(w, r, p, formState{User: &card.DirUser, Values: valuesOf(&card.DirUser, liveFields(fields))}, http.StatusOK)
}

// formContext reads what every save of the form needs: the custom
// fields and the Linux settings.
func (h *Handler) formContext(r *http.Request, p *panelPage) ([]core.DirField, bool, error) {
	all, err := h.core.AdminDirFields(r.Context(), p.who, core.DirKindUser)
	if err != nil {
		return nil, false, err
	}
	info, err := h.core.AdminDirInfo(r.Context(), p.who)
	if err != nil {
		return nil, false, err
	}
	return liveFields(all), info.Posix.Enabled, nil
}

// saveRefusal reads a refused value of a save into the problems of the
// form; false for a refusal the form does not explain.
func saveRefusal(p *panelPage, err error, v map[string]string, fields []core.DirField, problems map[string]string) bool {
	var e *core.Error
	if !errors.As(err, &e) || (e.Code != "exists" && e.Code != "invalid" && e.Code != codeLowNumber) {
		return false
	}
	name := formName(e.Field, fields)
	if name == "" {
		name = "uid"
	}
	problems[name] = fieldError(p, e, name, v[name])
	return true
}

func (h *Handler) userCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	if !p.Operator() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	fields, posix, err := h.formContext(r, p)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v, ok := readValues(r, fields)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	in, problems := userInput(p, v, fields, posix, true)
	if len(problems) > 0 {
		h.userForm(w, r, p, formState{Values: v, Errors: problems}, http.StatusUnprocessableEntity)
		return
	}
	var created core.DirUser
	switch h.run(w, r, p, dirHref(v["unit"], "", 1, ""), func() error {
		var err error
		created, err = h.core.AdminDirUserCreate(r.Context(), p.who, in)
		if saveRefusal(p, err, v, fields, problems) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(dirUserHref(created.ID), "user-created"))
	case invalid:
		if len(problems) == 0 {
			problems["uid"] = p.T("dir.form.error.invalid")
		}
		h.userForm(w, r, p, formState{Values: v, Errors: problems}, http.StatusUnprocessableEntity)
	case answered:
	}
}

// dnPage asks to confirm a change of the DN of a user before it is saved
// (SPEC §25.8).
type dnPage struct {
	*panelPage
	// Action is the form the page sends back to.
	Action  string
	Crumbs  []crumb
	Heading string
	Text    string
	NewUID  *splitView
	OldDN   string
	NewDN   string
	Changes string
	Fields  []hiddenField
}

// changedLabels names the fields whose values the form changes.
func changedLabels(p *panelPage, cur, v map[string]string, fields []core.DirField) []string {
	var attrs []string
	for _, f := range formAttrs {
		if f.name == "dob" && !p.Admin() {
			continue
		}
		if f.name != "unit" && f.name != "uid" && strings.TrimSpace(cur[f.name]) != v[f.name] {
			attrs = append(attrs, f.attr)
		}
	}
	for _, f := range fields {
		if name := customPrefix + f.Name; strings.TrimSpace(cur[name]) != v[name] {
			attrs = append(attrs, f.Name)
		}
	}
	return attrLabels(p, attrs, fields)
}

// saveForm reads the user a change is about, the version the form was
// read at and when that version was made.
func saveForm(r *http.Request) (id string, version *int64, modified time.Time, ok bool) {
	id, idValid := cardForm(r)
	version, versionOK := versionField(r)
	modified, err := time.Parse(time.RFC3339Nano, r.PostForm.Get("modified"))
	return id, version, modified, idValid && versionOK && err == nil
}

func (h *Handler) userSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	if !p.Operator() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	id, version, modified, ok := saveForm(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	fields, posix, err := h.formContext(r, p)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v, ok := readValues(r, fields)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	card, err := h.core.AdminDirUser(r.Context(), p.who, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	u := &card.DirUser
	// The form shows the version it was read at; a newer one is named
	// when the save is refused.
	shown := *u
	shown.Version, shown.Modified = *version, modified
	st := formState{User: &shown, Values: v, Errors: map[string]string{}}
	if r.PostForm.Get("back") != "" {
		h.userForm(w, r, p, st, http.StatusOK)
		return
	}
	in, problems := userInput(p, v, fields, posix, false)
	if len(problems) > 0 {
		st.Errors = problems
		h.userForm(w, r, p, st, http.StatusUnprocessableEntity)
		return
	}
	if (v["uid"] != u.UID || v["unit"] != u.Parent) && r.PostForm.Get("dn") == "" {
		h.dnCheck(w, r, p, u, v, fields)
		return
	}
	in.Version = version
	var conflict bool
	switch h.run(w, r, p, dirUserHref(id), func() error {
		_, err := h.core.AdminDirUserUpdate(r.Context(), p.who, id, in)
		var e *core.Error
		if errors.As(err, &e) && e.Code == "changed" {
			conflict = true
			return core.ErrInvalid
		}
		if saveRefusal(p, err, v, fields, st.Errors) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(dirUserHref(id), "user-saved"))
	case invalid:
		if conflict {
			h.conflict(w, r, p, id, v, modified, fields)
			return
		}
		if len(st.Errors) == 0 {
			st.Errors["uid"] = p.T("dir.form.error.invalid")
		}
		h.userForm(w, r, p, st, http.StatusUnprocessableEntity)
	case answered:
	}
}

// conflict shows the form again after another administrator changed the
// user: the values of the form are kept, the fields changed since the
// form was read are named, and the next save goes through.
func (h *Handler) conflict(w http.ResponseWriter, r *http.Request, p *panelPage, id string, v map[string]string, since time.Time, fields []core.DirField) {
	card, err := h.core.AdminDirUser(r.Context(), p.who, id)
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
	msg := p.T("dir.form.conflict_unknown")
	if names := attrLabels(p, attrs, fields); len(names) > 0 {
		msg = p.T("dir.form.conflict", "fields", strings.Join(names, ", "))
	}
	h.userForm(w, r, p, formState{User: &card.DirUser, Values: v, Conflict: msg}, http.StatusConflict)
}

// dnCheck shows the change of the DN of a user before it is saved.
func (h *Handler) dnCheck(w http.ResponseWriter, r *http.Request, base *panelPage, u *core.DirUser, v map[string]string, fields []core.DirField) {
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if _, ok := t.byID[v["unit"]]; v["unit"] != "" && !ok {
		h.userForm(w, r, base, formState{User: u, Values: v, Errors: map[string]string{"unit": base.T("dir.form.error.invalid")}}, http.StatusUnprocessableEntity)
		return
	}
	name := userTitle(u)
	p := dnPage{panelPage: base, Action: pathDirUserEdit, Heading: base.T("dir.dn.heading", "name", name), Text: base.T("dir.dn.text"), OldDN: u.DN,
		NewDN: "uid=" + v["uid"] + "," + t.dn(v["unit"])}
	for i := range p.Nav {
		p.Nav[i].Current = p.Nav[i].Href == pathDir
	}
	p.Title = p.T("dir.dn.title") + " · " + p.T("brand.name")
	p.Crumbs = append(t.pageCrumbs(base, u.Parent), crumb{Href: dirUserHref(u.ID), Text: name}, crumb{Text: p.T("dir.form.change")})
	if v["uid"] != u.UID {
		p.NewUID = splitOf(p.T("dir.dn.uid", "uid", slot), v["uid"], "")
	}
	if labels := changedLabels(base, valuesOf(u, fields), v, fields); len(labels) > 0 {
		p.Changes = strings.Join(labels, ", ")
	}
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

// formHref is the address of the form of a user.
func formHref(id string) string { return pathDirUserEdit + "?" + url.Values{"id": {id}}.Encode() }
