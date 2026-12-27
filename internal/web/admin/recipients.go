package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"aldap/internal/country"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// The recipients of data of people (SPEC §47.5): the page that lists them,
// the mark of an application that gets no data and the fields of its place.

// pathRecipients is the page of the recipients.
const pathRecipients = "/privacy/recipients"

// maxBasis bounds the ground of a transfer, in characters, as the core
// checks it.
const maxBasis = 256

// placeProblems say why a recipient gets no data and what to do.
var placeProblems = map[string]string{
	core.PlaceMissing: "recipients.problem.no_place", core.PlaceUnknown: "recipients.problem.unknown_place",
	core.PlaceRefused: "recipients.problem.refused_country", core.PlaceNoBasis: "recipients.problem.no_basis",
}

// problemText says why a recipient gets no data; a cause this version does
// not know reads as a place that is not set.
func (p *panelPage) problemText(problem string) string {
	key, ok := placeProblems[problem]
	if !ok {
		key = placeProblems[core.PlaceMissing]
	}
	return p.T(key)
}

// placeText names the place of a recipient.
func (p *panelPage) placeText(location string) string {
	switch location {
	case "":
		return "—"
	case core.PlaceOwn:
		return p.T("recipients.own")
	}
	return country.Name(p.Lang, location)
}

// placeView are the fields of the place of the data of an application.
type placeView struct {
	*panelPage
	// Location and Basis are the values with where they come from.
	Location, Basis valueView
	// Own is the server of the organization; Free are the countries that
	// need no ground, Others those that need one. Unset: no place is chosen.
	Own          optionView
	Free, Others []optionView
	Unset        bool
	// LocationError and BasisError are the messages of the fields; Focus is
	// the field to correct first.
	LocationError, BasisError, Focus string
	Max                              int
}

// placeFields fills the fields of the place.
func (p *panelPage) placeFields(location, basis valueView, errs map[string]string, focus string) *placeView {
	v := &placeView{panelPage: p, Location: location, Basis: basis, LocationError: errs[fPlace], BasisError: errs[fBasis], Focus: focus, Max: maxBasis,
		Own: optionView{Value: core.PlaceOwn, Label: p.T("recipients.own"), Checked: location.Value == core.PlaceOwn}}
	v.Unset = !v.Own.Checked
	options := func(codes []string) []optionView {
		out := make([]optionView, 0, len(codes))
		for _, c := range codes {
			out = append(out, optionView{Value: c, Label: country.Name(p.Lang, c), Checked: c == location.Value})
			v.Unset = v.Unset && c != location.Value
		}
		return out
	}
	free, others := country.Codes(p.Lang)
	v.Free, v.Others = options(free), options(others)
	return v
}

// filePlace fills the fields of the place of an application of the file;
// sent holds the values a refused form carried.
func (p *panelPage) filePlace(file, stored, sent core.AppValues, errs map[string]string, focus string) *placeView {
	location := p.valueOf(strOr(file.DataLocation), stored.DataLocation, sent.DataLocation, "")
	if location.Set {
		location.Hint = p.T("capp.set_here", "value", orName(p.placeText(strOr(file.DataLocation)), p.T("capp.none")))
	}
	return p.placeFields(location, p.valueOf(strOr(file.TransferBasis), stored.TransferBasis, sent.TransferBasis, p.T("capp.none")), errs, focus)
}

// checkPlace checks the fields of the place a form sent. Whether a place is
// missing where one is needed, and whether the country needs a ground, the
// core decides.
func (p *panelPage) checkPlace(location, basis string, errs map[string]string) {
	if location != "" && location != core.PlaceOwn && (!country.Known(location) || country.Refused(location)) {
		errs[fPlace] = p.T("capp.error.data_location")
	}
	if !oneLine(basis, maxBasis) {
		errs[fBasis] = p.T("capp.error.transfer_basis")
	}
}

// resetPlace returns one field of the place to the value of the file.
func resetPlace(field string, req *core.AppValues, file core.AppValues) {
	if field == fPlace {
		req.DataLocation = file.DataLocation
		return
	}
	req.TransferBasis = file.TransferBasis
}

// closedView is the mark of an application that gets no data of people.
type closedView struct {
	State ui.Chip
	Text  string
	// Set is where to set the place; FileKey is the key of the configuration
	// file when the console may not.
	Set     string
	FileKey string
}

// closedOf is the mark of an application; nil when it gets its data.
// editable: the console may change the application.
func (p *panelPage) closedOf(name, problem string, editable bool) *closedView {
	if problem == "" {
		return nil
	}
	v := &closedView{State: p.closedChip(), Text: p.problemText(problem)}
	switch {
	case !p.Admin():
	case editable:
		v.Set = appPlaceHref(name)
	default:
		v.FileKey = "[profile." + name + "] " + placeKey(problem)
	}
	return v
}

// closedChip is the state of a recipient that gets no data.
func (p *panelPage) closedChip() ui.Chip {
	return ui.Chip{Kind: "bad", Text: p.T("recipients.state.closed")}
}

// placeKey is the key to set for a problem of a place.
func placeKey(problem string) string {
	if problem == core.PlaceNoBasis {
		return "transfer_basis"
	}
	return "data_location"
}

// appPlaceHref leads to the place in the form of an application.
func appPlaceHref(name string) string {
	return pathAppEdit + "?" + url.Values{"name": {name}}.Encode() + "#" + fPlace
}

// recipientRow is one recipient of the page.
type recipientRow struct {
	Name, Mono, Kind string
	Place, Basis     string
	State            ui.Chip
	// Problem says why it gets nothing, Refused how much was refused.
	Problem, Refused string
	// Set is where to set the place, SetLabel names the recipient for the
	// link; FileKey is the key of the configuration file.
	Set, SetLabel string
	FileKey       string
}

// recipientsPage is the data of the page of the recipients.
type recipientsPage struct {
	*panelPage
	Sections []navItem
	Rows     []recipientRow
	// Closed says how many get no data; empty when all do.
	Closed string
	// Unread: the store is locked, so the list is not complete.
	Unread bool
	// Hosting says where the server itself is; HostingSet is where to say so.
	Hosting, HostingSet string
}

// recipientKinds name the kinds of a recipient.
var recipientKinds = map[string]string{
	core.RecipientApp: "recipients.kind.app", core.RecipientEvents: "recipients.kind.events", core.RecipientToken: "recipients.kind.token",
}

func (h *Handler) recipientsView(w http.ResponseWriter, r *http.Request) {
	base, ok := h.requestsPanel(w, r, "privacy.title")
	if !ok {
		return
	}
	list, err := h.core.AdminRecipients(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := recipientsPage{panelPage: base, Sections: base.sections(pathRecipients), Unread: list.Unread, Hosting: base.T("recipients.hosting.own"),
		HostingSet: editHref("privacy.hosting.data_location")}
	closed := 0
	for i := range list.Items {
		r := &list.Items[i]
		if r.Kind == core.RecipientHosting {
			p.Hosting = base.T("recipients.hosting.abroad", "country", base.placeText(r.Location))
			continue
		}
		if r.Problem != "" {
			closed++
		}
		p.Rows = append(p.Rows, base.recipientRow(r))
	}
	// Those that get nothing are first: they need an action.
	slices.SortStableFunc(p.Rows, func(a, b recipientRow) int { return boolOrder(a.Problem != "", b.Problem != "") })
	if closed > 0 {
		p.Closed = base.N("recipients.closed.count", closed)
	}
	h.render.Render(w, http.StatusOK, "recipients", p)
}

// boolOrder puts true before false.
func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// recipientRow renders one recipient.
func (p *panelPage) recipientRow(r *core.Recipient) recipientRow {
	v := recipientRow{Name: r.Title, Mono: r.Name, Kind: r.Kind, Place: p.placeText(r.Location), Basis: r.Basis,
		State: ui.Chip{Kind: "ok", Text: p.T("recipients.state.open")}}
	if key, ok := recipientKinds[r.Kind]; ok {
		v.Kind = p.T(key)
	}
	label := "recipients.change_label"
	if r.Problem != "" {
		label, v.State, v.Problem = "recipients.set_label", p.closedChip(), p.problemText(r.Problem)
		if r.Refused > 0 {
			v.Refused = p.T("recipients.refused", "count", strconv.FormatUint(r.Refused, 10))
		}
	}
	v.SetLabel = p.T(label, "name", orName(r.Title, r.Name))
	switch {
	case r.Form:
		v.Set = appPlaceHref(r.Name)
	case r.Edit != "":
		v.Set = editHref(r.Edit)
	default:
		v.FileKey = fileKeyOf(r)
	}
	return v
}

// fileKeyOf names the key of the place in the configuration file: its table
// as the file writes it, with the name of a table of an array.
func fileKeyOf(r *core.Recipient) string {
	key := r.Key[strings.LastIndexByte(r.Key, '.')+1:]
	if table, _, ok := strings.Cut(r.Path, "["); ok {
		return "[[" + table + "]] " + r.Name + ": " + key
	}
	return "[" + r.Path + "] " + key
}

// recipientsTile is the tile of the overview about the recipients that get
// no data: how many; "" while there are none.
func recipientsTile(p *panelPage) string {
	for _, a := range p.sess.Alerts {
		if a.Cause == core.AlertRecipients && a.Accounts > 0 {
			return p.N("recipients.closed.count", a.Accounts)
		}
	}
	return ""
}
