package privacy

// This file: the document of the notice built from the inputs and the
// texts of the administrator (SPEC §27.2).

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/country"
)

// Run is a piece of text; Code marks a contact address or a name shown as
// code.
type Run struct {
	Text string `json:"text"`
	Code bool   `json:"code,omitempty"`
}

// Block is a paragraph (Para) or a list of items (List).
type Block struct {
	Para []Run   `json:"para,omitempty"`
	List [][]Run `json:"list,omitempty"`
}

// Section is a titled part of a document.
type Section struct {
	// ID names the section: who, data, source, purpose, automated,
	// recipients, abroad, terms, where, rights, changes.
	ID      string  `json:"id"`
	Heading string  `json:"heading"`
	Blocks  []Block `json:"blocks"`
}

// Doc is a document in one language: the introduction and the sections.
type Doc struct {
	Lang     string    `json:"lang"`
	Intro    []Block   `json:"intro,omitempty"`
	Sections []Section `json:"sections"`
}

// fieldKeys are the texts of the built-in attributes (lower case);
// several attributes may share one text.
var fieldKeys = map[string]string{
	"uid": "user", "samaccountname": "user", "userprincipalname": "user",
	"givenname": "given", "sn": "surname", "cn": "full", "displayname": "full", "name": "full",
	"mail": "mail", "telephonenumber": "phones", "mobile": "phones", "homephone": "phones", "ipphone": "phones",
	"othertelephone": "phones", "othermobile": "phones", "title": "position",
	"departmentnumber": "department", "department": "department", "o": "organization", "company": "organization",
	"employeenumber": "employee", "employeeid": "employee", "preferredlanguage": "language",
	"dateofbirth": "birth", "schacdateofbirth": "birth", "birthdate": "birth",
	"description": "description", "parent": "unit", "ou": "unit", "member": "groups", "memberof": "groups",
	"sshpublickey": "ssh", "uidnumber": "linux", "gidnumber": "linux", "homedirectory": "linux", "loginshell": "linux",
	"manager": "manager", "physicaldeliveryofficename": "office", "streetaddress": "address", "l": "address",
	"st": "address", "postalcode": "address", "c": "address", "co": "address", "jpegphoto": "photo",
	"thumbnailphoto": "photo", "objectguid": "id", "entryuuid": "id", "objectsid": "id", "distinguishedname": "id",
}

// notPersonal are attributes that say nothing about a person.
var notPersonal = map[string]bool{"objectclass": true}

// labels names fields in the language of c, each text once, in order.
func (c *catalog) labels(fields []Field) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fields {
		attr := strings.ToLower(f.Attr)
		if notPersonal[attr] {
			continue
		}
		var text string
		switch {
		case f.Labels.In(c.lang) != "":
			text = f.Labels.In(c.lang)
		case fieldKeys[attr] != "":
			text = c.t("field." + fieldKeys[attr])
		default:
			text = f.Attr
		}
		if !seen[text] {
			seen[text] = true
			out = append(out, text)
		}
	}
	return out
}

// upperFirst writes the first letter as a capital.
func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func para(runs ...Run) Block { return Block{Para: runs} }

func plain(s string) []Run { return []Run{{Text: s}} }

// adminText turns a text of the administrator into paragraphs, one per
// non-empty line.
func adminText(s string) []Block {
	var out []Block
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, para(plain(line)...))
		}
	}
	return out
}

// system writes the line of a system that shows people their sign-in
// requests; write quotes its name for the document.
func (c *catalog) system(key string, s *System, write func(string) string) string {
	if s.Paired {
		key += "_paired"
	}
	return c.t(key, "name", write(s.Name), "fields", c.systemFields(s.Fields))
}

// systemFields names what a system is told about a person.
func (c *catalog) systemFields(fields []string) string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, c.t("system."+f))
	}
	return strings.Join(out, ", ")
}

// paired reports whether people connect a system themselves.
func (in *Inputs) paired() bool {
	return slices.ContainsFunc(in.Systems, func(s System) bool { return s.Paired })
}

// fields names the data the directory keeps of a person, each once.
func (c *catalog) fields(in *Inputs) []string {
	out := c.labels(in.Fields)
	if in.Linux {
		out = append(out, c.t("field.linux"))
	}
	if in.AppPasswords {
		out = append(out, c.t("field.app_passwords"))
	}
	return dedupe(out)
}

// data is the section of the data the service keeps.
func (c *catalog) data(in *Inputs) []Block {
	out := []Block{
		para(plain(upperFirst(c.t(c.in(in.Mode, "notice.data_text"), "fields", strings.Join(c.fields(in), ", "), "own", c.t(c.in(in.Mode, "notice.data_own")))))...),
		para(plain(c.t("notice.data_admin"))...),
	}
	if in.EventDays > 0 {
		out = append(out, para(plain(c.t("notice.data_events", "period", c.period(in.EventDays)))...))
	} else {
		out = append(out, para(plain(c.t("notice.data_events_off"))...))
	}
	out = append(out, para(plain(c.t("notice.data_device"))...))
	if in.BrowserDays > 0 {
		out = append(out, para(plain(c.t("notice.data_browsers", "period", c.period(in.BrowserDays)))...))
	}
	if in.Approvals {
		out = append(out, para(plain(c.t("notice.data_approvals"))...))
	}
	return out
}

// render builds the document of a language.
func render(lang string, in Inputs, t Texts) (Doc, error) {
	c, err := textsOf(lang)
	if err != nil {
		return Doc{}, err
	}
	d := Doc{Lang: c.lang, Intro: adminText(t.Intro.In(c.lang))}
	contact := map[string]string{"contact": in.Contact}
	sec := func(id string, blocks ...Block) {
		d.Sections = append(d.Sections, Section{ID: id, Heading: c.t("notice." + id), Blocks: blocks})
	}

	// Only a preview lacks one of the three: such a version is not
	// published.
	var who []Block
	if in.Controller != "" {
		who = append(who, para(plain(in.Controller)...))
	}
	if in.Address != "" {
		who = append(who, para(plain(c.t("notice.who_address", "address", in.Address))...))
	}
	if in.Contact != "" {
		who = append(who, para(c.runs("notice.who_contact", contact)...))
	}
	sec("who", who...)

	sec("data", c.data(&in)...)

	source := "notice.source_vault"
	if in.Mode == ModeStandalone {
		source = "notice.source_standalone"
	}
	sec("source", para(plain(c.t(source))...))
	sec("purpose", para(plain(c.t("notice.purpose_text", "controller", in.Controller))...))
	sec("automated", c.automated(&in, contact)...)

	if len(in.Recipients) == 0 {
		sec("recipients", para(plain(c.t("notice.recipients_none"))...))
	} else {
		items := make([][]Run, 0, len(in.Recipients))
		for _, r := range in.Recipients {
			items = append(items, plain(c.t("notice.recipients_item", "app", r.Name, "fields", strings.Join(c.labels(r.Fields), ", "))))
		}
		sec("recipients", para(plain(c.t("notice.recipients_text"))...), Block{List: items})
	}
	for _, name := range in.Notifiers {
		last := &d.Sections[len(d.Sections)-1]
		last.Blocks = append(last.Blocks, para(plain(c.t("notice.recipients_notifier", "name", name))...))
	}
	for _, name := range in.InactivityNotifiers {
		last := &d.Sections[len(d.Sections)-1]
		last.Blocks = append(last.Blocks, para(plain(c.t("notice.recipients_inactivity", "name", name))...))
	}
	for i := range in.Systems {
		last := &d.Sections[len(d.Sections)-1]
		last.Blocks = append(last.Blocks, para(plain(c.system("notice.recipients_system", &in.Systems[i], func(s string) string { return s }))...))
	}

	for i := range in.Receivers {
		last := &d.Sections[len(d.Sections)-1]
		last.Blocks = append(last.Blocks, para(plain(c.t("notice.recipients_"+in.Receivers[i].Kind, "name", in.Receivers[i].Name))...))
	}
	if in.hosted() {
		last := &d.Sections[len(d.Sections)-1]
		last.Blocks = append(last.Blocks, para(plain(c.t("notice.recipients_hosting"))...))
	}

	if abroad := append(c.abroad(in.abroad()), adminText(t.Abroad.In(c.lang))...); len(abroad) > 0 {
		sec("abroad", abroad...)
	} else {
		sec("abroad", para(plain(c.t("notice.abroad_default"))...))
	}

	sec("terms", Block{List: c.terms(&in)})

	if where := adminText(t.Where.In(c.lang)); len(where) > 0 {
		sec("where", where...)
	}

	rights := Block{List: [][]Run{
		plain(c.t("notice.rights_know")), plain(c.t("notice.rights_copy")), plain(c.t("notice.rights_correct")),
		plain(c.t("notice.rights_erase")), plain(c.t("notice.rights_object")), plain(c.t("notice.rights_complain")),
	}}
	if in.Contact != "" {
		sec("rights", rights, para(c.runs("notice.rights_text", contact)...))
	} else {
		sec("rights", rights, para(plain(c.t("notice.rights_text_bare"))...))
	}

	sec("changes", para(plain(c.t("notice.changes_text", "period", c.period(in.ChangeNoticeDays)))...))
	return d, nil
}

// terms are the retention terms, a line each.
func (c *catalog) terms(in *Inputs) [][]Run {
	terms := [][]Run{
		plain(c.t("notice.terms_access")),
		plain(c.t(c.in(in.Mode, "notice.terms_grace"), "period", c.period(in.GraceDays))),
		plain(upperFirst(c.t("notice.terms_anonymise", "period", c.period(in.AnonymiseAfterDays)))),
		plain(c.t("notice.terms_log")), plain(c.t("notice.terms_copy")),
	}
	if in.EventDays > 0 {
		terms = append(terms, plain(c.t("notice.terms_events", "period", c.period(in.EventDays))))
	}
	if in.EventDays > 0 || in.Names {
		terms = append(terms, plain(c.t("notice.terms_logins")))
	}
	if in.ValueDays > 0 {
		terms = append(terms, plain(upperFirst(c.t("notice.terms_values", "period", c.period(in.ValueDays)))))
	}
	if in.BackupDays > 0 {
		terms = append(terms, plain(c.t("notice.terms_backup", "period", c.period(in.BackupDays))))
	}
	return append(terms, plain(c.t("notice.terms_outside")))
}

// automated explains the decisions about access Insigno makes itself: when,
// from what data, how they end and the rights of the person (SPEC §47.3).
func (c *catalog) automated(in *Inputs, contact map[string]string) []Block {
	var items [][]Run
	if in.Failures {
		items = append(items, plain(c.t("notice.automated_failures")))
	}
	if in.Inactivity {
		items = append(items, plain(c.t("notice.automated_inactivity")))
	}
	if in.Approvals {
		items = append(items, plain(c.t("notice.automated_pause")))
	}
	if in.Lockdown {
		items = append(items, plain(c.t("notice.automated_lockdown")))
	}
	if in.Names {
		items = append(items, plain(c.t("notice.automated_names")))
	}
	if len(items) == 0 {
		return []Block{para(plain(c.t("notice.automated_none"))...)}
	}
	out := []Block{para(plain(c.t("notice.automated_text"))...), {List: items}, para(plain(c.t("notice.automated_rights"))...)}
	if in.Contact != "" {
		out = append(out, para(c.runs("notice.automated_contact", contact)...))
	}
	return out
}

// abroad says which recipients keep data abroad, and in which country each.
func (c *catalog) abroad(places []Place) []Block {
	if len(places) == 0 {
		return nil
	}
	var items [][]Run
	var grounds []string
	for i := range places {
		p := &places[i]
		items = append(items, plain(c.t("notice.abroad_item", "who", c.placeName(p, func(s string) string { return s }), "country", country.Name(c.lang, p.Country))))
		if p.Ground {
			grounds = append(grounds, country.Name(c.lang, p.Country))
		}
	}
	out := []Block{para(plain(c.t("notice.abroad_text"))...), {List: items}}
	if len(grounds) > 0 {
		out = append(out, para(plain(c.t("notice.abroad_ground", "countries", strings.Join(dedupe(grounds), ", ")))...))
	}
	return out
}

// placeName names the recipient of a place; write quotes a name for the
// document.
func (c *catalog) placeName(p *Place, write func(string) string) string {
	return c.t("notice.place_"+p.Kind, "name", write(p.Name))
}

// dedupe keeps the first of equal texts.
func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
