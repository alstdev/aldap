package admin

// This file: the sign-in history in the console (SPEC §38.5): the
// selection of the page of events, its export to a file for the role
// admin and the section of the card of a user.

import (
	"bytes"
	"encoding/csv"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

const (
	// showSignins is the filter of the page of events that lists the
	// sign-in history.
	showSignins = "sign-ins"
	// pathEventsExport downloads the selection as a CSV file.
	pathEventsExport = "/events/export"
	// maxSigninText bounds a name and an application of a selection, as
	// the core does.
	maxSigninText = 256
)

// signinResults are the results a selection offers, in their order.
var signinResults = []string{"ok", "fail", "blocked", "lock", "unlock"}

// signinKinds are the events of the sign-in history and their results.
var signinKinds = map[string]string{
	"bind_ok": "ok", "web_login_ok": "ok", "bind_fail": "fail", "web_login_fail": "fail",
	"bind_blocked": "blocked", "web_blocked": "blocked", "lock": "lock", "unlock": "unlock",
}

// signinForm is the selection of sign-ins as the form holds it: the days
// of the period are dates of the local time of the console.
type signinForm struct {
	Account, Address, App, Result, From, To string
}

// readSigninForm reads the selection of the page or of the export form;
// field and errKey name the first wrong field and its message.
func readSigninForm(v url.Values) (f signinForm, field, errKey string) {
	get := func(k string) string { return strings.TrimSpace(v.Get(k)) }
	f = signinForm{Account: get("account"), Address: get("address"), App: get("app"), Result: get("result"), From: get("from"), To: get("to")}
	from, fromOK := dayOf(f.From)
	to, toOK := dayOf(f.To)
	switch {
	case len(f.Account) > maxSigninText || !plainText(f.Account):
		return f, "account", "events.signins.account_invalid"
	case f.Address != "" && !addressLooksValid(f.Address):
		return f, "address", "events.signins.address_invalid"
	case len(f.App) > maxSigninText || !plainText(f.App):
		return f, "app", "events.signins.choose"
	case f.Result != "" && !slices.Contains(signinResults, f.Result):
		return f, "result", "events.signins.choose"
	case !fromOK:
		return f, "from", "events.signins.date_invalid"
	case !toOK:
		return f, "to", "events.signins.date_invalid"
	case !from.IsZero() && !to.IsZero() && to.Before(from):
		return f, "to", "events.signins.period_invalid"
	}
	return f, "", ""
}

// plainText reports a valid text without control characters.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// addressLooksValid accepts an IP address or a network.
func addressLooksValid(s string) bool {
	if strings.Contains(s, "/") {
		_, err := netip.ParsePrefix(s)
		return err == nil
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// dayOf reads a date of the form; the zero time for none.
func dayOf(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, true
	}
	t, err := time.ParseInLocation(dateLayout, s, time.Local)
	return t, err == nil
}

// query is the selection for the core: the period from the start of the
// first day to the end of the last one.
func (f signinForm) query() core.SigninQuery {
	q := core.SigninQuery{Account: f.Account, Address: f.Address, App: f.App, Result: f.Result}
	if t, _ := dayOf(f.From); !t.IsZero() { // checked by readSigninForm
		q.Since = t.UTC().Format(time.RFC3339)
	}
	if t, _ := dayOf(f.To); !t.IsZero() { // checked by readSigninForm
		q.Until = t.AddDate(0, 0, 1).UTC().Format(time.RFC3339)
	}
	return q
}

// fields are the values of the selection a form carries on.
func (f signinForm) fields() []hiddenField {
	var out []hiddenField
	for _, kv := range [][2]string{{"account", f.Account}, {"address", f.Address}, {"app", f.App}, {"result", f.Result}, {"from", f.From}, {"to", f.To}} {
		if kv[1] != "" {
			out = append(out, hiddenField{Name: kv[0], Value: kv[1]})
		}
	}
	return out
}

// signinsHref is the page of events with the sign-ins of a selection.
func signinsHref(fields ...hiddenField) string {
	v := url.Values{"show": {showSignins}}
	for _, f := range fields {
		v.Set(f.Name, f.Value)
	}
	return pathEvents + "?" + v.Encode()
}

// signinView is the selection of sign-ins on the page of events.
type signinView struct {
	Form signinForm
	// Apps and Results are the options of the form.
	Apps, Results []optionView
	// Field and Error name a wrong field of the form.
	Field, Error string
	// Buffer: the history is not kept, the list holds the recent events
	// in memory.
	Buffer bool
	// Reset clears the selection; Fields carry it on to the export.
	Reset  string
	Fields []hiddenField
	// Export offers the file to the role admin.
	Export bool
}

// rowLinks adds to a row of events the links to the sign-ins of its
// person and of its address.
func rowLinks(p *panelPage, v *eventRow, e core.Event) {
	if e.Account != "" {
		v.PersonHref, v.PersonLabel = signinsHref(hiddenField{Name: "account", Value: e.Account}), p.T("events.row.person_label", "name", e.Account)
	}
	if decisionOf(e) == decisionNotMe && e.Account != "" && p.Vault() && p.Operator() {
		v.RequireHref, v.RequireLabel = requireHref(cardHref(e.Account), core.AgeKindMain, ""), p.T("events.row.require_label", "name", e.Account)
	}
	if v.Address != "" && addressLooksValid(v.Address) {
		v.AddressHref, v.AddressLabel = signinsHref(hiddenField{Name: "address", Value: v.Address}), p.T("events.row.address_label", "address", v.Address)
	}
}

// signinCount describes a record of joined events: how many and the last;
// empty for one, unless it stands for others than it names.
func signinCount(cat *ui.Catalog, e core.Event, now time.Time) string {
	n, ok := e.Data["count"].(float64)
	key, result := "events.again", signinKinds[e.Event]
	switch result {
	case "ok":
		key = "signins.count"
	case "blocked":
		key = "signins.refusals"
	}
	switch others, _ := e.Data["others"].(bool); { //nolint:errcheck // false for another type
	case !ok, result == "" && e.Data["last"] == nil: // a count of the event itself
		return ""
	case others && result == "blocked" && e.ClientIP != "":
		key = "signins.others"
	case others:
		key = "events.more"
	case n < 2:
		return ""
	}
	last := e.Time()
	if s, ok := e.Data["last"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			last = t
		}
	}
	return cat.N(key, int(n), "time", cat.ClockOrDay(last, now))
}

// signIns fills the page of events with a selection of sign-ins.
func (h *Handler) signIns(w http.ResponseWriter, r *http.Request, p *eventsPage, v url.Values, status int) {
	f, field, errKey := readSigninForm(v)
	s := &signinView{Form: f, Reset: signinsHref(), Fields: f.fields(), Export: p.Admin()}
	p.Signin = s
	apps, err := h.core.AdminAppNames(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	s.Apps = appOptions(p.panelPage, apps, f.App)
	s.Results = []optionView{{Label: p.T("signins.result.any"), Checked: f.Result == ""}}
	for _, res := range signinResults {
		s.Results = append(s.Results, optionView{Value: res, Label: p.T("signins.result." + res), Checked: res == f.Result})
	}
	if errKey != "" {
		s.Field, s.Error = field, p.T(errKey)
		h.render.Render(w, http.StatusBadRequest, "events", p)
		return
	}
	q := f.query()
	q.Limit = eventsShown
	list, err := h.core.AdminSignins(r.Context(), p.who, q)
	switch {
	case errors.Is(err, core.ErrInvalid):
		s.Field, s.Error = "account", p.T("events.signins.refused")
		h.render.Render(w, http.StatusBadRequest, "events", p)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	s.Buffer = list.Source == core.SourceBuffer
	cat := p.Catalog()
	for i := len(list.Records) - 1; i >= 0; i-- {
		e := list.Records[i]
		row := eventRow{eventView: eventOf(cat, e, p.Now), App: signinApp(cat, e), Count: signinCount(cat, e, p.Now)}
		rowLinks(p.panelPage, &row, e)
		p.Events = append(p.Events, row)
	}
	if len(list.Records) >= eventsShown {
		p.Note = p.N("events.newest", eventsShown)
	}
	h.render.Render(w, status, "events", p)
}

// signinApp names where a sign-in happened: the application, or the
// console or the user page.
func signinApp(cat *ui.Catalog, e core.Event) string {
	if e.Profile != "" {
		return e.Profile
	}
	switch e.Data["app"] {
	case "admin":
		return cat.T("signins.app.admin")
	case "portal":
		return cat.T("signins.app.portal")
	}
	return ""
}

// eventsExport downloads a selection of sign-ins as a CSV file: the role
// admin with a fresh 2FA code each time (SPEC §38.5).
func (h *Handler) eventsExport(w http.ResponseWriter, r *http.Request) {
	base, ok := h.action(w, r, "events.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	p := h.eventsPageOf(base, showSignins)
	f, _, errKey := readSigninForm(r.PostForm)
	if errKey != "" {
		h.signIns(w, r, p, r.PostForm, http.StatusBadRequest)
		return
	}
	code, codeOK := codeField(r)
	if !codeOK || code == "" {
		p.CodeError = p.T("dir.code.refused")
		h.signIns(w, r, p, r.PostForm, http.StatusForbidden)
		return
	}
	list, err := h.core.AdminSigninExport(r.Context(), base.who, f.query(), code)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrCode):
		p.CodeError = p.T("dir.code.refused")
		h.signIns(w, r, p, r.PostForm, http.StatusForbidden)
		return
	default:
		h.refused(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sign-ins-`+base.Now.Local().Format("20060102-1504")+`.csv"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(signinCSV(base.Catalog(), list.Records)) //nolint:errcheck // the client went away
}

// csvBOM lets spreadsheet programs read the file as UTF-8.
const csvBOM = "\ufeff"

// signinCSV writes the records as CSV: a header in the language of the
// console, then the values as the events carry them.
func signinCSV(cat *ui.Catalog, recs []core.Event) []byte {
	var b bytes.Buffer
	b.WriteString(csvBOM)
	w := csv.NewWriter(&b)
	head := []string{"time", "event", "result", "account", "address", "app", "reason", "scope", "count", "last"}
	for i, k := range head {
		head[i] = cat.T("events.csv." + k)
	}
	_ = w.Write(head) //nolint:errcheck // a write to a buffer; Flush reports
	for _, e := range recs {
		account := e.Account
		if account == "" {
			account = e.AccountHash
		}
		app := e.Profile
		if a, ok := e.Data["app"].(string); ok && app == "" {
			app = a
		}
		row := []string{e.TS, e.Event, signinKinds[e.Event], account, e.ClientIP, app, e.Reason, dataText(e, "scope"), dataText(e, "count"), dataText(e, "last")}
		for i := range row {
			row[i] = csvCell(row[i])
		}
		_ = w.Write(row) //nolint:errcheck // a write to a buffer; Flush reports
	}
	w.Flush()
	return b.Bytes()
}

// dataText is a value of the data of an event as text.
func dataText(e core.Event, key string) string {
	switch v := e.Data[key].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// csvCell keeps a value from being read as a formula by a spreadsheet
// program: a cell that starts with one of = + - @ or a tab or a carriage
// return gets an apostrophe first (OWASP, CSV injection).
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// signinRow is one sign-in of the card of a user.
type signinRow struct {
	ISO, Time    string
	App, Address string
	// Profile: App is the name of an application, not a text.
	Profile       bool
	Result, Class string
	// Detail describes a refusal, a lock or the joined sign-ins; Where is
	// where a lock acts.
	Detail, Where string
}

// cardSignins fills the section of the sign-ins of the card.
func (p *userPage) cardSignins(card *core.UserCard) {
	cat := p.Catalog()
	p.SignInsBuffer = card.SignInsFrom == core.SourceBuffer
	p.SignInsHref = signinsHref(hiddenField{Name: "account", Value: card.Account})
	for i := len(card.SignIns) - 1; i >= 0; i-- {
		e := card.SignIns[i]
		res := signinKinds[e.Event]
		v := signinRow{App: signinApp(cat, e), Profile: e.Profile != "", Address: e.ClientIP, Result: cat.T("signins.result." + res), Where: lockPlace(cat, e)}
		if res == "" {
			v.Result = e.Event
		}
		switch res {
		case "ok":
			v.Detail = signinCount(cat, e, p.Now)
		case "fail", "blocked":
			v.Detail, v.Class = refusalText(cat, e), "event-warn"
			if n := signinCount(cat, e, p.Now); n != "" {
				v.Detail += "; " + n
			}
		case "lock":
			v.Detail = eventText(cat, e)
		}
		if t := e.Time(); !t.IsZero() {
			v.ISO, v.Time = ui.ISO(t), cat.DayTime(t, p.Now)
		}
		p.SignIns = append(p.SignIns, v)
	}
}

// refusalText describes why a sign-in was refused; the text of the event
// for a reason without one.
func refusalText(cat *ui.Catalog, e core.Event) string {
	key := "signins.reason." + e.Reason
	if e.Reason != "" && cat.Has(key) {
		return cat.T(key)
	}
	return eventText(cat, e)
}

// lockPlace names where a lock, its removal or a refusal by a lock acts;
// empty for another event.
func lockPlace(cat *ui.Catalog, e core.Event) string {
	switch dataText(e, "scope") {
	case core.ScopeAll:
		return cat.T("locks.scope.all")
	case core.ScopeDirectory:
		return cat.T("locks.scope.directory")
	case core.ScopeApp:
		return e.Profile
	}
	return ""
}

// eventsPageOf is the page of events with its filters, show current.
func (h *Handler) eventsPageOf(base *panelPage, show string) *eventsPage {
	p := &eventsPage{panelPage: base}
	for _, g := range eventGroups {
		if g.admin && !base.Admin() {
			continue
		}
		href := pathEvents
		if g.value != "" {
			href += "?" + url.Values{"show": {g.value}}.Encode()
		}
		p.Filters = append(p.Filters, filterView{Href: href, Label: p.T(g.key), Current: g.value == show})
	}
	return p
}
