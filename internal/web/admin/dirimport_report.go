package admin

import (
	"net/http"
	"strings"

	"aldap/internal/web/core"
)

// importReportPage is the report of a check with its confirmation.
type importReportPage struct {
	*panelPage
	Crumbs  []crumb
	Heading string
	Sub     string
	Counts  []importCountRow
	Ignored string
	Skipped importList
	// NotMoved are the attributes of the file that are not moved.
	Roles, Matched importList
	NotMoved       []importNotMovedView
	NotMovedMore   string
	Notes          importList
	// State is nil for a table and without users.
	State     *core.ImportState
	Passwords *importPasswordsView
	Updated   importList
	Created   importList
	// ID and Confirm name the check the form imports; Confirm is empty
	// when the import changes nothing.
	ID, Confirm string
	Hold        string
	Submit      string
	CodeError   string
}

// importCountRow is the numbers of one kind of entries.
type importCountRow struct {
	Kind                            string
	Create, Update, Unchanged, Skip int
}

// importList is a list of a report with its heading and the number of
// the items it leaves out.
type importList struct {
	Title string
	Items []importItemView
	More  string
}

// importItemView is one entry of a list of a report: Sub is its DN or
// its line; Member the member a note is about, or the group of a role; Text
// the reason or what changes; After the members or the state it leads to.
type importItemView struct {
	Name, Sub, Member, Text, After string
}

// importNotMovedView is an attribute of the file that is not moved.
type importNotMovedView struct {
	Attr, Entries, Text string
}

// importPasswordsView is the section of the passwords of a report.
type importPasswordsView struct {
	Moved, Unsafe, Without, Kept int
	Capture                      string
	UnsafeLead                   string
	Users                        []importUnsafeView
	More                         string
}

// importUnsafeView is a user whose password is not moved.
type importUnsafeView struct {
	Account, Form, Note string
	// Mono writes the form as it is in the file.
	Mono bool
}

// Reasons of a report, as the core names them.
const (
	whyExists    = "exists"
	whyInvalid   = "invalid"
	whyRequired  = "required"
	whyDuplicate = "duplicate"
	whyMarked    = "marked"
	whyDiffers   = "differs"
	pwWeak       = "weak"
	pwCost       = "cost"
	schemePlain  = "plain"
	schemeOther  = "other"
)

// whyKeys are the texts of the reasons that need no value of a field.
var whyKeys = map[string]string{
	"cycle": "import.why.cycle", "computer": "import.why.computer", "unit": "import.why.unit", "kind": "import.why.kind",
	"in_use": "import.why.in_use", "depth": "import.why.depth",
}

// matchedKeys are the texts of the accounts found here; importRoleKeys
// those of the changes of the roles of the console; importStateKeys those of the
// state of a user after the import.
var (
	matchedKeys = map[string]string{"same_login": "import.matched.same_login", "linked": "import.matched.linked",
		"password_left": "import.matched.password_left", "password_moved": "import.matched.password_moved"}
	importRoleKeys  = map[string]string{"role_gained": "import.roles.gained", "role_lost": "import.roles.lost"}
	importStateKeys = map[string]string{"active": "import.state.active", "disabled": "import.state.disabled", "expired": "import.state.expired"}
)

// notMovedKeys are the texts of the reasons an attribute is not moved.
var notMovedKeys = map[string]string{
	"no_field": "import.nm.no_field", "binary": "import.nm.binary", "more_values": "import.nm.more_values",
	"bad_value": "import.nm.bad_value", "lockout": "import.nm.lockout",
}

// noteKeys are the texts of the members that are not added.
var noteKeys = map[string]string{
	"member_missing": "import.note.member_missing", "member_skipped": "import.note.member_skipped",
	"members": "import.note.members",
}

// entriesKeys count the entries of a kind.
var entriesKeys = map[string]string{
	core.ImportUser: "import.entries.user", core.ImportGroup: "import.entries.group", core.ImportUnit: "import.entries.ou",
}

// reportPage writes the report of a check.
func (h *Handler) reportPage(w http.ResponseWriter, r *http.Request, base *panelPage, check core.ImportCheck, codeError string, status int) {
	rep := check.Report
	if rep == nil {
		h.Fail(w, r, http.StatusServiceUnavailable)
		return
	}
	info, err := h.core.AdminImportInfo(r.Context(), base.who)
	if err != nil {
		h.importRefused(w, r, err)
		return
	}
	t, err := h.tree(r, base)
	if err != nil {
		h.importRefused(w, r, err)
		return
	}
	users, err := h.core.AdminDirFields(r.Context(), base.who, core.DirKindUser)
	if err != nil {
		h.importRefused(w, r, err)
		return
	}
	groups, err := h.core.AdminDirFields(r.Context(), base.who, core.DirKindGroup)
	if err != nil {
		h.importRefused(w, r, err)
		return
	}
	p := importReportPage{panelPage: base, ID: check.ID, Confirm: check.Confirm, CodeError: codeError}
	p.Crumbs = []crumb{{Href: pathImport, Text: p.T("import.title")}, {Text: p.T("import.check")}}
	p.Heading = p.heading(check, info.Source)
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Sub = p.subLine(check, info.Source, t)
	p.Counts = []importCountRow{
		{Kind: p.T("import.kind.units"), Create: rep.Units.Create, Update: rep.Units.Update, Unchanged: rep.Units.Unchanged, Skip: rep.Units.Skip},
		{Kind: p.T("import.kind.users"), Create: rep.Users.Create, Update: rep.Users.Update, Unchanged: rep.Users.Unchanged, Skip: rep.Users.Skip},
		{Kind: p.T("import.kind.groups"), Create: rep.Groups.Create, Update: rep.Groups.Update, Unchanged: rep.Groups.Unchanged, Skip: rep.Groups.Skip},
	}
	if rep.Ignored > 0 {
		p.Ignored = p.T("import.ignored", "n", rep.Ignored)
	}
	labels := func(kind string, attrs []string) string {
		if kind == core.ImportGroup {
			return strings.Join(groupLabels(p.panelPage, attrs, groups), ", ")
		}
		return strings.Join(attrLabels(p.panelPage, attrs, users), ", ")
	}
	p.Skipped = p.list("import.skipped", rep.Skipped, check.Omitted.Skipped, func(it core.ImportItem) importItemView {
		v := itemView(p.panelPage, it)
		v.Text = p.reason(it, labels)
		return v
	})
	p.Updated = p.list("import.updated", rep.Updated, check.Omitted.Updated, func(it core.ImportItem) importItemView {
		v := itemView(p.panelPage, it)
		v.Text = labels(it.Kind, it.Fields)
		v.After = p.after(it)
		return v
	})
	p.Created = p.list("import.created", rep.Created, check.Omitted.Created, func(it core.ImportItem) importItemView {
		v := itemView(p.panelPage, it)
		v.After = p.after(it)
		return v
	})
	p.Roles = p.list("import.roles.title", rep.Roles, check.Omitted.Roles, func(it core.ImportItem) importItemView {
		return importItemView{Name: it.Name, Sub: it.DN, Member: it.Field, Text: p.text(importRoleKeys, it.Reason, "import.roles.any")}
	})
	p.Matched = p.list("import.matched.title", rep.Matched, check.Omitted.Matched, func(it core.ImportItem) importItemView {
		return importItemView{Name: it.Name, Sub: it.DN, Text: p.text(matchedKeys, it.Reason, "import.matched.any")}
	})
	p.Notes = p.list("import.notes", rep.Notes, check.Omitted.Notes, func(it core.ImportItem) importItemView {
		v := importItemView{Name: it.Name, Member: it.DN, Text: p.T("import.note.any")}
		if key, ok := noteKeys[it.Reason]; ok {
			v.Text = p.T(key)
		}
		return v
	})
	p.notMoved(rep.NotMoved, check.Omitted.NotMoved)
	if rep.State != nil && rep.State.Users > 0 {
		p.State = rep.State
	}
	p.Passwords = p.passwords(rep.Passwords, check.Omitted.Accounts, info.Source)
	if p.Confirm != "" {
		p.confirmation(check)
	}
	h.render.Render(w, status, "import_report", p)
}

// text is the text of a reason, or unknown when the page has none for it.
func (p *importReportPage) text(keys map[string]string, reason, unknown string) string {
	if key, ok := keys[reason]; ok {
		return p.T(key)
	}
	return p.T(unknown)
}

// after says whom a group gets and in which state a user is after the
// import.
func (p *importReportPage) after(it core.ImportItem) string {
	switch {
	case len(it.Added) > 0 && it.AddedMore > 0:
		return p.N("import.members_more", it.AddedMore, "names", strings.Join(it.Added, ", "))
	case len(it.Added) > 0:
		return p.T("import.members", "names", strings.Join(it.Added, ", "))
	}
	if key, ok := importStateKeys[it.State]; ok {
		return p.T(key)
	}
	return ""
}

// heading names what a check read.
func (p *importReportPage) heading(check core.ImportCheck, src *core.ImportSource) string {
	server := check.Format == core.ImportServer
	switch {
	case server && src != nil && !src.Hidden:
		return p.T("import.heading_server", "url", src.URL)
	case server:
		return p.T("import.heading_server_any")
	case check.Name != "":
		return p.T("import.heading_file", "name", check.Name)
	}
	return p.T("import.heading_file_any")
}

// notMoved lists the fields that are not moved.
func (p *importReportPage) notMoved(items []core.ImportNotMoved, omitted int) {
	for _, n := range items {
		v := importNotMovedView{Attr: n.Attr, Text: p.T("import.nm.any")}
		if key, ok := entriesKeys[n.Kind]; ok {
			v.Entries = p.N(key, n.Entries)
		}
		if key, ok := notMovedKeys[n.Reason]; ok {
			v.Text = p.T(key)
		}
		p.NotMoved = append(p.NotMoved, v)
	}
	if omitted > 0 {
		p.NotMovedMore = p.N("import.more_fields", omitted)
	}
}

// confirmation says what the button of the import does and how long the
// check holds.
func (p *importReportPage) confirmation(check core.ImportCheck) {
	rep := check.Report
	created := rep.Units.Create + rep.Users.Create + rep.Groups.Create
	updated := rep.Units.Update + rep.Users.Update + rep.Groups.Update
	switch {
	case updated == 0:
		p.Submit = p.T("import.run_create", "created", created)
	case created == 0:
		p.Submit = p.T("import.run_update", "updated", updated)
	default:
		p.Submit = p.T("import.run_both", "created", created, "updated", updated)
	}
	hold := "import.hold_file"
	if check.Format == core.ImportServer {
		hold = "import.hold_server"
	}
	span := importHold
	if check.Expires != nil && check.Expires.After(check.Checked) {
		span = check.Expires.Sub(check.Checked)
	}
	p.Hold = p.T(hold, "span", p.Catalog().Span(span))
}

// subLine says when a check was made and with which choices.
func (p *importReportPage) subLine(check core.ImportCheck, src *core.ImportSource, t *dirTree) string {
	parts := []string{p.T("import.checked_at", "time", p.Catalog().Clock(check.Checked))}
	switch {
	case check.Format == core.ImportServer && src != nil && !src.KeepTree && src.Hidden:
		parts = append(parts, p.T("import.tree.server_unit"))
	case check.Format == core.ImportServer && src != nil && !src.KeepTree:
		parts = append(parts, p.T("import.tree.unit", "unit", src.TargetOU))
	case check.Format == core.ImportServer:
		parts = append(parts, p.T("import.tree.server_same"))
	case check.Unit != "":
		parts = append(parts, p.T("import.tree.unit", "unit", t.path(check.Unit)))
	default:
		parts = append(parts, p.T("import.tree.file_same"))
	}
	if check.Update {
		parts = append(parts, p.T("import.update_on"))
	} else {
		parts = append(parts, p.T("import.update_off"))
	}
	return strings.Join(parts, " · ")
}

// list makes a list of a report with its heading.
func (p *importReportPage) list(titleKey string, items []core.ImportItem, omitted int, view func(core.ImportItem) importItemView) importList {
	l := importList{Title: p.T(titleKey, "n", len(items)+omitted)}
	for _, it := range items {
		l.Items = append(l.Items, view(it))
	}
	if omitted > 0 {
		l.More = p.N("import.more", omitted)
	}
	return l
}

// itemView names an entry: by its login or name, with its DN, or its
// line in a file without DNs.
func itemView(p *panelPage, it core.ImportItem) importItemView {
	v := importItemView{Name: it.Name, Sub: it.DN}
	if v.Sub == "" && it.Line > 0 {
		v.Sub = p.T("import.line", "line", it.Line)
	}
	return v
}

// Texts of the reasons that name a field every directory has, by the
// kind of the entry and the field.
var (
	existsKeys = map[string]string{
		core.ImportUser + "/uid": "import.why.exists_uid", core.ImportUser + "/mail": "import.why.exists_mail",
		core.ImportGroup + "/cn": "import.why.exists_cn",
	}
	requiredKeys = map[string]string{
		core.ImportUser + "/uid": "import.why.required_uid", core.ImportUser + "/sn": "import.why.required_sn",
		core.ImportGroup + "/cn": "import.why.required_cn",
	}
	duplicateKeys = map[string]string{
		core.ImportUser + "/uid": "import.why.duplicate_uid", core.ImportGroup + "/cn": "import.why.duplicate_cn",
	}
)

// reason says why an entry is skipped.
func (p *importReportPage) reason(it core.ImportItem, labels func(kind string, attrs []string) string) string {
	own := it.Kind + "/" + strings.ToLower(it.Field)
	label := func() string { return labels(it.Kind, []string{it.Field}) }
	switch it.Reason {
	case whyExists:
		if key, ok := existsKeys[own]; ok {
			return p.T(key, "value", it.Value)
		}
		return p.T("import.why.exists", "field", label(), "value", it.Value)
	case whyInvalid:
		switch {
		case own == core.ImportUser+"/uid":
			return p.T("import.why.invalid_uid", "value", it.Value)
		case it.Value == "":
			return p.T("import.why.invalid_any", "field", label())
		}
		return p.T("import.why.invalid", "field", label(), "value", it.Value)
	case whyRequired:
		if key, ok := requiredKeys[own]; ok {
			return p.T(key)
		}
		return p.T("import.why.required", "field", label())
	case whyDuplicate:
		if key, ok := duplicateKeys[own]; ok && it.Value != "" {
			return p.T(key, "value", it.Value)
		}
		return p.T("import.why.duplicate")
	case whyMarked:
		if own == core.ImportGroup+"/cn" {
			return p.T("import.why.marked_cn", "name", it.Name)
		}
		return p.T("import.why.marked")
	case whyDiffers:
		return p.T("import.why.differs", "fields", labels(it.Kind, it.Fields))
	}
	if key, ok := whyKeys[it.Reason]; ok {
		return p.T(key)
	}
	return p.T("import.why.refused")
}

// passwords is the section of the passwords; nil when the report has no
// users.
func (p *importReportPage) passwords(pw core.ImportPasswords, omitted int, src *core.ImportSource) *importPasswordsView {
	unsafe := omitted
	for _, u := range pw.Unsafe {
		unsafe += len(u.Accounts)
	}
	if pw.Moved+pw.Kept+pw.Without+unsafe == 0 {
		return nil
	}
	v := &importPasswordsView{Moved: pw.Moved, Unsafe: unsafe, Without: pw.Without + unsafe, Kept: pw.Kept}
	if src != nil && src.CaptureUntil != nil && src.CaptureUntil.After(p.Now) {
		v.Capture = p.T("import.pw.capture", "date", p.Catalog().DayYear(*src.CaptureUntil))
	} else {
		v.Capture = p.T("import.pw.no_capture")
	}
	weak := true
	for _, u := range pw.Unsafe {
		form, note, mono := u.Scheme, "", true
		switch u.Scheme {
		case schemePlain:
			form, mono = p.T("import.pw.plain"), false
		case schemeOther:
			form, mono = p.T("import.pw.unknown"), false
		}
		switch u.Reason {
		case pwWeak:
		case pwCost:
			note, weak = p.T("import.pw.cost"), false
		default:
			note, weak = p.T("import.pw.unsupported"), false
		}
		if u.Scheme == schemeOther {
			note = ""
		}
		for _, a := range u.Accounts {
			v.Users = append(v.Users, importUnsafeView{Account: a, Form: form, Note: note, Mono: mono})
		}
	}
	v.UnsafeLead = p.T("import.pw.unsafe_lead")
	if !weak {
		v.UnsafeLead = p.T("import.pw.unsafe_lead_other")
	}
	if omitted > 0 {
		v.More = p.N("import.more_users", omitted)
	}
	return v
}
