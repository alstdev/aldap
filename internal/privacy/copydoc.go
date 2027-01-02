package privacy

// This file: the document of the copy of data (SPEC §27.3): one HTML file
// in UTF-8 without scripts, styles or external resources, every text from
// the catalog of its language.

import (
	"bytes"
	"html/template"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// copyRow is a row of a table: a heading (rows) or cells (columns).
type copyRow struct {
	Head  string
	Cells []string
}

// copyTable is a section with a table; None is shown without rows.
type copyTable struct {
	Title string
	Note  string
	Cols  []string
	Rows  []copyRow
	None  string
}

// copyView is what the template writes.
type copyView struct {
	Lang      string
	PageTitle string
	Title     string
	Person    string
	Formed    string
	// Record and Access are tables of headed rows.
	Record copyTable
	Access copyTable
	// Lists are the tables with columns, in order.
	Lists []copyTable
	// Facts heads the sections of the notice; its introduction is not
	// part of the copy.
	Facts string
	Doc   Doc
}

var copyTemplate = template.Must(template.New("copy").Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.PageTitle}}</title>
</head>
<body>
<h1>{{.Title}}</h1>
<p>{{.Person}}</p>
<p>{{.Formed}}</p>
{{template "rows" .Record}}
{{template "rows" .Access}}
{{range .Lists}}<h2>{{.Title}}</h2>
{{if .Note}}<p>{{.Note}}</p>
{{end}}{{if .Rows}}<table><thead><tr>{{range .Cols}}<th scope="col">{{.}}</th>{{end}}</tr></thead><tbody>{{range .Rows}}<tr>{{range .Cells}}<td>{{.}}</td>{{end}}</tr>{{end}}</tbody></table>
{{else}}<p>{{.None}}</p>
{{end}}{{end}}<h2>{{.Facts}}</h2>
{{range .Doc.Sections}}<h3>{{.Heading}}</h3>
{{range .Blocks}}{{template "block" .}}{{end}}{{end}}</body>
</html>
{{define "rows"}}<h2>{{.Title}}</h2>
<table><tbody>{{range .Rows}}<tr><th scope="row">{{.Head}}</th><td>{{index .Cells 0}}</td></tr>{{end}}</tbody></table>
{{end}}{{define "block"}}{{if .List}}<ul>{{range .List}}<li>{{range .}}{{.Text}}{{end}}</li>{{end}}</ul>
{{else}}<p>{{range .Para}}{{.Text}}{{end}}</p>
{{end}}{{end}}`))

// copyFieldKeys are the texts of the built-in attributes (lower case).
var copyFieldKeys = map[string]string{
	"uid": "uid", "samaccountname": "uid", "userprincipalname": "upn", "distinguishedname": "dn", "dn": "dn",
	"givenname": "given", "sn": "sn", "cn": "cn", "displayname": "display", "mail": "mail",
	"telephonenumber": "phones", "othertelephone": "phones", "mobile": "mobiles", "othermobile": "mobiles",
	"title": "title", "departmentnumber": "dept", "department": "dept", "o": "org", "company": "org",
	"employeenumber": "emp", "employeeid": "emp", "preferredlanguage": "lang", "description": "descr",
	"dateofbirth": "birth", "schacdateofbirth": "birth", "birthdate": "birth",
	"uidnumber": "uidn", "homedirectory": "home", "loginshell": "shell", "sshpublickey": "keys",
	"parent": "unit", "ou": "unit", "memberof": "groups", "member": "groups", ValueGroups: "groups",
}

// copyWhatKeys name the entries of the log whose kind says more than the
// fields, as on the user card.
var copyWhatKeys = map[string]string{
	"collect/record": "collect_record", "collect/copy": "collect_copy",
	"restrict/block": "block", "change/block": "unblock", "change/name": "name", "change/role": "role", "delete/totp": "totp", "delete/app_password": "app_password",
	"restrict/disabled": "disabled", "change/disabled": "enabled",
	"restrict/deletion": "deleted", "change/deletion": "restored",
	"export/acknowledgements": "export_acks", "export/notice_unread": "export_unread", "export/copy": "export_copy", "export/copy_download": "download_copy",
	"restrict/password": "must_change", "export/password_age": "export_password_age",
	"export/recording": "export_recording", "view/recording": "view_recording",
	"export/diagnostics": "export_diagnostics", "view/log": "view_log", "view/request": "view_request", "view/change_values": "view_changes",
	"link/password": "link_password", "link/totp": "link_totp", "link/console": "link_console",
	"request/registered": "request_registered", "request/closed": "request_closed",
}

// copyKeyTypes are the texts of the types of SSH keys, by the type
// without the OpenSSH suffix of the security-key types.
var copyKeyTypes = map[string]string{
	"ssh-ed25519": "ed25519", "ssh-rsa": "rsa",
	"ecdsa-sha2-nistp256": "ecdsa", "ecdsa-sha2-nistp384": "ecdsa", "ecdsa-sha2-nistp521": "ecdsa",
	"sk-ssh-ed25519": "sk_ed25519", "sk-ecdsa-sha2-nistp256": "sk_ecdsa",
}

// keyType names the type of an SSH key.
func (c *catalog) keyType(t string) string {
	if key, ok := copyKeyTypes[strings.SplitN(t, "@", 2)[0]]; ok {
		return c.t("copy.key." + key)
	}
	return t
}

// date writes a day with its year: "16 Dec 2026".
func (c *catalog) date(t time.Time) string {
	t = t.Local()
	return strconv.Itoa(t.Day()) + " " + c.t("month."+strconv.Itoa(int(t.Month()))) + " " + t.Format("2006")
}

// fieldLabel names an attribute: the label of a custom field, the text of
// a built-in one, else the attribute itself.
func (c *catalog) fieldLabel(attr string, labels Lang) string {
	if l := labels.In(c.lang); l != "" {
		return l
	}
	if key, ok := copyFieldKeys[strings.ToLower(attr)]; ok {
		return c.t("copy.field." + key)
	}
	return attr
}

// values joins the values of a field; a value that is not text (a photo,
// a certificate) is named by its size.
func (c *catalog) values(vals []string) string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
			out = append(out, v)
		} else {
			out = append(out, c.n("copy.binary", len(v)))
		}
	}
	return strings.Join(out, ", ")
}

// renderCopy writes the copy of data of the request r.
func renderCopy(lang string, d *CopyData, r *Request, reqs []Request, acks []Ack, doc Doc, now time.Time) ([]byte, error) {
	c, err := textsOf(lang)
	if err != nil {
		return nil, err
	}
	labels := map[string]Lang{}
	for _, f := range d.Fields {
		labels[strings.ToLower(f.Attr)] = f.Labels
	}
	v := copyView{Lang: c.lang, PageTitle: c.t("copy.page_title", "org", d.Org), Title: c.t("copy.title"),
		Formed: c.t("copy.formed", "date", c.date(now), "request", c.date(r.Created)), Facts: c.t("copy.facts"), Doc: doc}
	if d.Name != "" {
		v.Person = c.t("copy.person", "name", d.Name, "account", r.Account, "org", d.Org)
	} else {
		v.Person = c.t("copy.person_bare", "account", r.Account, "org", d.Org)
	}
	v.Record = copyTable{Title: c.t("copy.record")}
	for _, f := range d.Fields {
		if len(f.Values) > 0 {
			v.Record.Rows = append(v.Record.Rows, copyRow{Head: c.fieldLabel(f.Attr, f.Labels), Cells: []string{c.values(f.Values)}})
		}
	}
	v.Access = c.accessTable(d)
	if d.SSH {
		t := copyTable{Title: c.t("copy.ssh"), Cols: []string{c.t("copy.col.type"), c.t("copy.col.name"), c.t("copy.col.added")}, None: c.t("copy.none")}
		for _, k := range d.Keys {
			added := ""
			if k.Added != nil {
				added = c.date(*k.Added)
			}
			t.Rows = append(t.Rows, copyRow{Cells: []string{c.keyType(k.Type), k.Comment, added}})
		}
		v.Lists = append(v.Lists, t)
	}
	v.Lists = append(v.Lists, c.requestsTable(r, reqs), c.acksTable(acks), c.browsersTable(d))
	if len(d.Systems) > 0 {
		v.Lists = append(v.Lists, c.systemsTable(d))
	}
	v.Lists = append(v.Lists, c.signinsTable(d))
	if len(d.Events) > 0 {
		v.Lists = append(v.Lists, c.eventsTable(d))
	}
	if d.ValueDays > 0 || len(d.Values) > 0 {
		v.Lists = append(v.Lists, c.valuesTable(d))
	}
	v.Lists = append(v.Lists, c.logTable(d.Entries, labels))
	var buf bytes.Buffer
	if err := copyTemplate.Execute(&buf, &v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// accessTable is the section «Access».
func (c *catalog) accessTable(d *CopyData) copyTable {
	state := d.Access
	if !slices.Contains([]string{AccessActive, AccessDisabled, AccessExpired, AccessLocked, AccessMarked}, state) {
		state = AccessNone
	}
	blocks := c.t("copy.none")
	if len(d.Blocks) > 0 {
		parts := make([]string, 0, len(d.Blocks))
		for _, b := range d.Blocks {
			if b.Until != nil {
				parts = append(parts, c.t("copy.block_until", "reason", b.Reason, "from", c.date(b.From), "until", c.date(*b.Until)))
			} else {
				parts = append(parts, c.t("copy.block", "reason", b.Reason, "from", c.date(b.From)))
			}
		}
		blocks = strings.Join(parts, "; ")
	}
	t := copyTable{Title: c.t("copy.access"), Rows: []copyRow{
		{Head: c.t("copy.access_state"), Cells: []string{c.t("copy.state." + state)}},
		{Head: c.t("copy.blocks"), Cells: []string{blocks}},
	}}
	row := func(head, cell string) { t.Rows = append(t.Rows, copyRow{Head: head, Cells: []string{cell}}) }
	if d.HeldSince != nil {
		row(c.t("copy.held"), c.t("copy.held_since", "date", c.date(*d.HeldSince)))
	}
	if d.LinkOnly {
		row(c.t("copy.link_only"), c.t("copy.link_only_text"))
	}
	if d.LastAction != nil {
		row(c.t("copy.last_action"), c.date(*d.LastAction))
	}
	for _, a := range d.AppUses {
		row(c.t("copy.app_last", "app", a.App), c.date(a.Last))
	}
	if d.PasswordSet != nil {
		row(c.t("copy.password"), c.date(*d.PasswordSet))
	}
	totp := c.t("copy.totp_off")
	if d.TOTP {
		totp = c.t("copy.totp_on")
	}
	row(c.t("copy.totp"), totp)
	for _, x := range d.Inactivity {
		head := c.t("copy.inactive_account")
		if x.App != "" {
			head = c.t("copy.inactive_app", "app", x.App)
		}
		cell := c.t("copy.inactive_soon", "date", c.date(x.Date))
		if x.Locked {
			cell = c.t("copy.inactive_locked", "date", c.date(x.Date))
		}
		row(head, cell)
	}
	for _, a := range d.AppPasswords {
		cell := c.t("copy.app_password_unused", "set", c.date(a.Set))
		if a.Last != nil {
			cell = c.t("copy.app_password_used", "set", c.date(a.Set), "last", c.date(*a.Last))
		}
		row(c.t("copy.app_password", "app", a.App), cell)
	}
	if d.Role != "" {
		row(c.t("copy.role"), c.t("register.role."+roleKey(d.Role)))
		row(c.t("copy.admin_actions"), c.t("copy.admin_actions_text"))
	}
	if d.ConsolePasswordSet != nil {
		row(c.t("copy.console_password"), c.date(*d.ConsolePasswordSet))
	}
	return t
}

// requestsTable lists the requests of the person, the oldest first.
func (c *catalog) requestsTable(this *Request, reqs []Request) copyTable {
	t := copyTable{Title: c.t("copy.requests"), Cols: []string{c.t("copy.col.sent"), c.t("copy.col.request"), c.t("copy.col.result")}, None: c.t("copy.none")}
	sorted := slices.Clone(reqs)
	slices.SortStableFunc(sorted, func(a, b Request) int { return a.Created.Compare(b.Created) })
	for _, q := range sorted {
		var result string
		switch {
		case q.ID == this.ID:
			result = c.t("copy.result.this")
		case q.Open():
			result = c.t("copy.result.open")
		case q.Outcome == OutcomeRefused:
			result = c.t("copy.result.refused", "date", c.date(*q.Closed))
		default:
			result = c.t("copy.result.done", "date", c.date(*q.Closed))
		}
		t.Rows = append(t.Rows, copyRow{Cells: []string{c.date(q.Created), c.t("copy.type." + q.Type), result}})
	}
	return t
}

// acksTable lists the versions of the notice the person read.
func (c *catalog) acksTable(acks []Ack) copyTable {
	t := copyTable{Title: c.t("copy.acks"), Cols: []string{c.t("copy.col.version"), c.t("copy.col.when")}, None: c.t("copy.none")}
	sorted := slices.Clone(acks)
	slices.SortStableFunc(sorted, func(a, b Ack) int { return a.At.Compare(b.At) })
	for _, a := range sorted {
		t.Rows = append(t.Rows, copyRow{Cells: []string{strconv.Itoa(a.Version), c.date(a.At)}})
	}
	return t
}

// browsersTable lists the trusted browsers of the person, the oldest
// first.
func (c *catalog) browsersTable(d *CopyData) copyTable {
	t := copyTable{Title: c.t("copy.browsers"), None: c.t("copy.none")}
	if d.BrowserDays > 0 {
		t.Note = c.t("copy.browsers_text", "period", c.period(d.BrowserDays))
	}
	for _, k := range []string{"page", "browser", "added", "last", "days"} {
		t.Cols = append(t.Cols, c.t("copy.col."+k))
	}
	sorted := slices.Clone(d.Browsers)
	slices.SortStableFunc(sorted, func(a, b CopyBrowser) int { return a.Added.Compare(b.Added) })
	for i := range sorted {
		b := &sorted[i]
		days := make([]string, 0, len(b.Days))
		for _, day := range b.Days {
			days = append(days, c.date(day))
		}
		t.Rows = append(t.Rows, copyRow{Cells: []string{c.t("copy.signin_page." + b.Page), c.browser(b), c.date(b.Added), c.date(b.Used), strings.Join(days, ", ")}})
	}
	return t
}

// valueLabel names what a change is of.
func (c *catalog) valueLabel(e *CopyValue) string {
	switch e.Attr {
	case ValueDisabled:
		return c.t("copy.access_state")
	case ValueExpires, ValueMarked, ValuePassword, ValueAppPassword, ValueConsolePassword:
		return c.t("copy.value." + e.Attr)
	case ValueTOTP:
		return c.t("copy.totp")
	}
	return c.fieldLabel(e.Attr, e.Labels) // "groups" is among the fields
}

// valuesTable lists the data of the person before and after its changes,
// the oldest first.
func (c *catalog) valuesTable(d *CopyData) copyTable {
	t := copyTable{Title: c.t("copy.values"), None: c.t("copy.none")}
	if d.ValueDays > 0 {
		t.Note = c.t("copy.values_text", "period", c.period(d.ValueDays))
	}
	if d.ValuesCut {
		t.Note += " " + c.t("copy.signins_cut")
	}
	for _, k := range []string{"when", "data", "from", "to"} {
		t.Cols = append(t.Cols, c.t("copy.col."+k))
	}
	for i := range d.Values {
		e := &d.Values[i]
		from, to := c.changed(e.Attr, e.From), c.changed(e.Attr, e.To)
		if e.Secret {
			from, to = "", c.t("copy.value.changed")
		}
		t.Rows = append(t.Rows, copyRow{Cells: []string{c.dayTime(e.At), c.valueLabel(e), from, to}})
	}
	return t
}

// changed writes the values of a field before or after a change.
func (c *catalog) changed(attr string, vals []string) string {
	switch attr {
	case ValueDisabled:
		if len(vals) == 0 {
			return c.t("copy.state.active")
		}
		return c.t("copy.state.disabled")
	case ValueExpires, ValueMarked:
		if len(vals) > 0 {
			if t, err := time.Parse(time.RFC3339, vals[0]); err == nil {
				return c.dayTime(t)
			}
		}
	}
	return c.values(vals)
}

// systemsTable lists the systems that show the person the sign-in
// requests.
func (c *catalog) systemsTable(d *CopyData) copyTable {
	t := copyTable{Title: c.t("copy.systems"), Note: c.t("copy.systems_text"), None: c.t("copy.none")}
	for _, k := range []string{"name", "gets", "connected"} {
		t.Cols = append(t.Cols, c.t("copy.col."+k))
	}
	for i := range d.Systems {
		s := &d.Systems[i]
		since := c.t("copy.systems_admin")
		if s.Since != nil {
			since = c.date(*s.Since)
		}
		t.Rows = append(t.Rows, copyRow{Cells: []string{s.Name, upperFirst(c.systemFields(s.Fields)), since}})
	}
	return t
}

// browser names a browser and its system.
func (c *catalog) browser(b *CopyBrowser) string {
	name := func(group, code string) string {
		if key := group + code; c.has(key) {
			return c.t(key)
		}
		return c.t(group + "another")
	}
	return name("copy.browser.", b.Kind) + ", " + name("copy.system.", b.System)
}

// signinsTable lists the sign-ins of the person within the term of the
// history, the oldest first; without a history it says so.
func (c *catalog) signinsTable(d *CopyData) copyTable {
	t := copyTable{Title: c.t("copy.signins"), None: c.t("copy.signins_none")}
	if d.SigninDays <= 0 {
		t.None = c.t("copy.signins_off")
		return t
	}
	t.Note = c.t("copy.signins_text", "period", c.period(d.SigninDays))
	if d.SigninsCut {
		t.Note += " " + c.t("copy.signins_cut")
	}
	if len(d.Logins) > 0 {
		t.Note += " " + c.t("copy.signins_names", "names", strings.Join(d.Logins, "; "))
	}
	for _, k := range []string{"when", "app", "address", "result", "details", "scope"} {
		t.Cols = append(t.Cols, c.t("copy.col."+k))
	}
	sorted := slices.Clone(d.SignIns)
	slices.SortStableFunc(sorted, func(a, b CopySignin) int { return a.First.Compare(b.First) })
	for i := range sorted {
		s := &sorted[i]
		app := s.App
		if app == "" && (s.Page == SigninPagePortal || s.Page == SigninPageConsole) {
			app = c.t("copy.signin_page." + s.Page)
		}
		t.Rows = append(t.Rows, copyRow{Cells: []string{c.dayTime(s.First), app, s.Address, c.t("copy.signin_result." + s.Result), c.signinDetails(s), c.signinScope(s)}})
	}
	return t
}

// eventsTable lists the other events about the person within the same term,
// the oldest first.
func (c *catalog) eventsTable(d *CopyData) copyTable {
	t := copyTable{Title: c.t("copy.events"), Note: c.t("copy.events_text", "period", c.period(d.SigninDays)), None: c.t("copy.none")}
	if d.SigninsCut {
		t.Note += " " + c.t("copy.signins_cut")
	}
	for _, k := range []string{"when", "event", "app", "details"} {
		t.Cols = append(t.Cols, c.t("copy.col."+k))
	}
	sorted := slices.Clone(d.Events)
	slices.SortStableFunc(sorted, func(a, b CopyEvent) int { return a.First.Compare(b.First) })
	for i := range sorted {
		e := &sorted[i]
		key := "copy.event." + e.Kind
		if !c.has(key) {
			key = "copy.event_other"
		}
		details := ""
		if e.Count > 1 {
			details = c.n("copy.signins_count", e.Count, "time", clock(e.Last))
		}
		t.Rows = append(t.Rows, copyRow{Cells: []string{c.dayTime(e.First), c.t(key), e.App, details}})
	}
	return t
}

// signinDetails is why a sign-in was refused, the end of a lock and how
// many equal records of the day the entry joins.
func (c *catalog) signinDetails(s *CopySignin) string {
	var parts []string
	if s.Reason != "" {
		text := s.Reason
		if key := "copy.signin_reason." + s.Reason; c.has(key) {
			text = c.t(key)
		}
		parts = append(parts, text)
	}
	if s.Until != nil {
		parts = append(parts, c.t("copy.signins_until", "time", c.dayTime(*s.Until)))
	}
	if s.Count > 1 {
		parts = append(parts, c.n("copy.signins_count", s.Count, "time", clock(s.Last)))
	}
	return strings.Join(parts, "; ")
}

func (c *catalog) signinScope(s *CopySignin) string {
	switch s.Scope {
	case SigninScopeAll, SigninScopeDirectory:
		return c.t("copy.signin_scope." + s.Scope)
	case SigninScopeApp:
		return s.App
	}
	return ""
}

// clock writes the time of the day, dayTime the day and the time.
func clock(t time.Time) string { return t.Local().Format("15:04") }

func (c *catalog) dayTime(t time.Time) string { return c.date(t) + ", " + clock(t) }

// logTable lists the actions with the data of the person, the oldest
// first: the day, the action and the purpose, never who acted.
func (c *catalog) logTable(entries []LogEntry, labels map[string]Lang) copyTable {
	t := copyTable{Title: c.t("copy.log"), Note: c.t("copy.log_text"),
		Cols: []string{c.t("copy.col.when"), c.t("copy.col.action"), c.t("copy.col.purpose")}, None: c.t("copy.none")}
	sorted := slices.Clone(entries)
	slices.SortStableFunc(sorted, func(a, b LogEntry) int { return a.Time.Compare(b.Time) })
	for i := range sorted {
		e := &sorted[i]
		t.Rows = append(t.Rows, copyRow{Cells: []string{c.date(e.Time), c.logAction(e, labels), c.logPurpose(e)}})
	}
	return t
}

func (c *catalog) logAction(e *LogEntry, labels map[string]Lang) string {
	what := ""
	if len(e.What) > 0 {
		what = e.What[0]
	}
	if key, ok := copyWhatKeys[e.Action+"/"+what]; ok {
		return c.t("copy.action." + key)
	}
	switch {
	case e.Action == ActView:
		return c.t("copy.action.view_card")
	case e.Action == ActChange && len(e.What) > 0:
		names := make([]string, 0, len(e.What))
		for _, a := range e.What {
			names = append(names, c.fieldLabel(a, labels[strings.ToLower(a)]))
		}
		return c.t("copy.action.change_fields", "fields", strings.Join(dedupe(names), ", "))
	}
	return c.t("copy.action." + e.Action)
}

func (c *catalog) logPurpose(e *LogEntry) string {
	if e.Request != nil {
		return c.t("copy.purpose.request", "type", c.t("copy.type."+e.Request.Type), "date", c.date(e.Request.Created))
	}
	if e.Purpose == PurposeAccount {
		return c.t("copy.purpose.account")
	}
	return c.t("copy.purpose.records")
}
