package admin

// This file: the page of the log of values (SPEC §42.3): the values of
// settings before and after a change. It is a page of level 3: without
// the permission of the server the core refuses, and the page says how to
// get one.

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"aldap/internal/web/core"
)

// pathConfigChanges is the page of the changes of settings.
const pathConfigChanges = "/settings/config/changes"

// changesPerPage is the number of records on a page.
const changesPerPage = 50

// maxChangesKey is the longest key or id of a record the core takes.
const maxChangesKey = 256

// changeRow is one change of a setting on the page.
type changeRow struct {
	// From and To are JSON text, as on the page of the configuration.
	Time, Key, From, To string
	// Secret: the value is not kept; Part: only a part that is not shown
	// changed; File: the value of the file applies again.
	Secret, Part, File bool
	By, IP             string
}

// changesPage is the data of the page of the changes of settings.
type changesPage struct {
	*panelPage
	Crumbs []crumb
	// Locked: the session has no permission of the server.
	Locked bool
	Error  string
	Key    string
	// Off: the term of the records is 0 days, none are written.
	Off  bool
	Rows []changeRow
	// Older is the address of the next page; empty on the last.
	Older string
}

// configChanges shows the changes of settings, the newest first.
func (h *Handler) configChanges(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "config.changes.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	p := changesPage{panelPage: base, Crumbs: []crumb{{Href: pathSettings, Text: base.T("settings.title")},
		{Href: pathConfig, Text: base.T("config.title")}, {Text: base.T("config.changes.title")}}}
	q := r.URL.Query()
	p.Key = strings.TrimSpace(q.Get("key"))
	before := q.Get("before")
	if len(p.Key) > maxChangesKey || len(before) > maxChangesKey {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !base.Permit.Active() {
		p.Locked = true
		h.render.Render(w, http.StatusOK, "changes", p)
		return
	}
	list, err := h.core.AdminConfigChanges(r.Context(), base.who, core.ChangesQuery{Key: p.Key, Before: before, Limit: changesPerPage})
	switch {
	case errors.Is(err, core.ErrPermit):
		// The permission ended between the two calls.
		p.Locked = true
	case refusalCode(err) == core.CodeNoStore:
		p.Error = p.T("config.changes.no_store")
	case err != nil:
		h.refused(w, r, err)
		return
	default:
		p.fill(list)
	}
	h.render.Render(w, http.StatusOK, "changes", p)
}

// fill puts the records on the page.
func (p *changesPage) fill(list core.ValueChanges) {
	p.Off = list.Days == 0
	for i := range list.Entries {
		e := &list.Entries[i]
		row := changeRow{Time: p.Catalog().DayTime(e.Time, p.Now), Key: e.Key, From: e.From, To: e.To,
			Secret: e.Secret, Part: !e.Secret && e.From == e.To, File: e.Origin == core.OriginFile, By: e.By, IP: e.IP}
		if e.By == core.ByServer {
			row.By = p.T("config.changes.server")
		}
		p.Rows = append(p.Rows, row)
	}
	if n := len(list.Entries); list.More && n > 0 {
		v := url.Values{"before": {list.Entries[n-1].ID}}
		if p.Key != "" {
			v.Set("key", p.Key)
		}
		p.Older = pathConfigChanges + "?" + v.Encode()
	}
}
