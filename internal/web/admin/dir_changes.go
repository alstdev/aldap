package admin

// This file: the page of the values of a user of the own directory before
// and after their changes (SPEC §42.3). Only administrators open it, and
// the core writes every reading into the log of actions with personal
// data.

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// cardValueKeys are the texts of the fields of the log that are no
// attribute.
var cardValueKeys = map[string]string{
	core.CardGroups: "dir.history.groups", core.CardParent: "dir.form.unit", core.CardMarked: "dir.state.marked",
	core.CardPassword: "dir.changes.password", core.CardTOTP: "dir.changes.totp",
	core.CardAppPassword: "dir.changes.app_password", core.CardConsolePassword: "dir.changes.console_password",
}

// cardChangeRow is one change on the page.
type cardChangeRow struct {
	ISO, Time, Field, Who string
	// Account: Who is the login of a person.
	Account bool
	// Secret: the values are not kept.
	Secret bool
	// Values are the value before and the value after.
	Values [2]cardValue
}

// cardValue is a value on the page; without a text there is none.
type cardValue struct {
	Text string
	// Mono: the font of identifiers.
	Mono bool
}

// cardChangesPage is the data of the page of the changes of a user.
type cardChangesPage struct {
	*panelPage
	Crumbs []crumb
	UID    string
	// Off: the term of the records is 0 days, none are written.
	Off  bool
	Rows []cardChangeRow
	// Older is the address of the next page; empty on the last.
	Older string
}

func dirUserChangesHref(id string) string {
	return pathDirUserChanges + "?" + url.Values{"id": {id}}.Encode()
}

// dirUserChanges shows the changes of a user, the newest first.
func (h *Handler) dirUserChanges(w http.ResponseWriter, r *http.Request) {
	base, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	id, before := r.URL.Query().Get("id"), r.URL.Query().Get("before")
	if id == "" || !idOK(id) || len(before) > maxChangesKey {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminDirUserChanges(r.Context(), base.who, id, before, changesPerPage)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	fields, err := h.core.AdminDirFields(r.Context(), base.who, core.DirKindUser)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	base.Title = base.T("dir.changes.title") + " · " + base.T("brand.name")
	for i := range base.Nav {
		base.Nav[i].Current = base.Nav[i].Href == pathDir
	}
	p := cardChangesPage{panelPage: base, UID: list.UID, Off: list.Days == 0,
		Crumbs: []crumb{{Href: pathDir, Text: base.T("dir.title")}, {Href: dirUserHref(id), Text: list.UID}, {Text: base.T("dir.changes.title")}}}
	for i := range list.Entries {
		p.Rows = append(p.Rows, p.row(&list.Entries[i], fields))
	}
	if n := len(list.Entries); list.More && n > 0 {
		p.Older = pathDirUserChanges + "?" + url.Values{"id": {id}, "before": {list.Entries[n-1].ID}}.Encode()
	}
	h.render.Render(w, http.StatusOK, "dir_changes", p)
}

// row writes a change with the labels and the values of the card.
func (p *cardChangesPage) row(c *core.CardChange, fields []core.DirField) cardChangeRow {
	row := cardChangeRow{ISO: ui.ISO(c.At), Time: p.Catalog().DayTime(c.At, p.Now), Secret: c.Secret, Who: c.By, Account: true}
	if c.By == core.BySystem {
		row.Who, row.Account = p.T("user.history.system"), false
	}
	if key, ok := cardValueKeys[c.Field]; ok {
		row.Field = p.T(key)
	} else {
		row.Field = attrLabels(p.panelPage, []string{c.Field}, fields)[0]
	}
	mono := false
	switch c.Field {
	case "uid", "mail", "uidNumber", "homeDirectory", "loginShell", "sshPublicKey", core.CardParent:
		mono = true
	}
	for i, v := range [][]string{c.From, c.To} {
		row.Values[i] = cardValue{Text: p.value(c.Field, v, fields), Mono: mono}
	}
	return row
}

// value writes the values of a field; "" for none.
func (p *cardChangesPage) value(field string, values []string, fields []core.DirField) string {
	if len(values) == 0 {
		if field == "disabled" {
			return p.T("dir.state.active")
		}
		return ""
	}
	cat := p.Catalog()
	switch field {
	case "disabled":
		return p.T("dir.state.disabled")
	case "dateOfBirth":
		return p.birthDate(values[0])
	case "expires", core.CardMarked:
		if t, err := time.Parse(time.RFC3339, values[0]); err == nil {
			return cat.DayTime(t, p.Now)
		}
	}
	for i := range fields {
		if f := &fields[i]; strings.EqualFold(f.Name, field) {
			return p.fieldValue(f, values)
		}
	}
	return strings.Join(values, ", ")
}
