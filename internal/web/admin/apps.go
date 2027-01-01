package admin

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// The pages of the applications (SPEC §32.9): the list, the page of one
// application with its people and the technical logins.

const (
	pathApp        = "/apps/app"
	pathTechLogins = "/apps/logins"
	pathAppTest    = "/apps/test"
	pathAppGuide   = "/apps/guide"
	// appPeoplePerPage is the size of a page of the people of an
	// application.
	appPeoplePerPage = 25
	// Bounds of the form that checks what an application sees.
	maxTestFilter = 4096
	maxTestBase   = 1024
	maxTestAttrs  = 64
)

// appHref writes the address of the page of an application.
func appHref(name string) string {
	return pathApp + "?" + url.Values{"name": {name}}.Encode()
}

// appPeopleHref writes the address of the page of an application with a
// search and a page of its people.
func appPeopleHref(name, q string, page int) string {
	v := url.Values{"name": {name}}
	if q != "" {
		v.Set("q", q)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	return pathApp + "?" + v.Encode() + "#pp-h"
}

// appTabs are the two sections of the page of applications.
func appTabs(p *panelPage, logins bool) []navItem {
	return []navItem{{Href: pathApps, Label: p.T("apps.tab.apps"), Current: !logins},
		{Href: pathTechLogins, Label: p.T("apps.tab.logins"), Current: logins}}
}

// appRow is one application of the list.
type appRow struct {
	Name, Title, Href string
	Port, People      string
	Copy              string
	// Sync offers the update of the directory copy now; SyncLabel names
	// the application for the button.
	Sync       bool
	SyncLabel  string
	Transition string
	// From says where the application comes from; Changes what the
	// console may change in it.
	From, Changes string
	// Closed marks an application that gets no data of people.
	Closed *closedView
}

// appsPage is the data of the list of applications (SPEC §21.3, §32.9).
type appsPage struct {
	*panelPage
	Tabs []navItem
	Apps []appRow
	// Dates is true where applications have a transition period: in
	// vault.
	Dates bool
	// Console shows where each application comes from and what the
	// console may change: where the service keeps values (vault and
	// standalone). Create offers a new application.
	Console bool
	Create  bool
	Hint    []textPart
	// Lead is the key of the line under the heading.
	Lead string
}

var cacheKeys = map[string]string{"replica": "apps.copy.replica", "ttl": "apps.copy.ttl", "none": "apps.copy.none"}

func (h *Handler) apps(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	list, err := h.core.AdminApps(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := appsPage{panelPage: base, Tabs: appTabs(base, false), Dates: base.Vault(), Console: base.Vault(), Lead: "overview.apps.lead"}
	if p.Console && base.sess.Console != nil && base.sess.Console.Apps {
		p.Lead = "capp.list.lead"
	}
	if p.Console {
		p.Create = p.Admin() && base.sess.Console != nil && base.sess.Console.Apps && !base.sess.Console.ReadOnly
		p.Hint = p.codeText("capp.list.hint", map[string]string{"apps": "console_apps = true", "edit": `console = "edit"`})
	}
	cat := p.Catalog()
	for _, a := range list {
		row := appRow{Name: a.Name, Title: a.Title, Href: appHref(a.Name), Port: ports(a.Listen), People: "—",
			Copy: copyText(cat, a.Cache), Transition: transitionEnd(cat, a, p.Now)}
		row.From, row.Changes = consoleColumns(p.panelPage, a)
		row.Closed = p.closedOf(a.Name, a.Closed, a.Editable || a.Origin == core.AppFromConsole)
		if a.NotApplied {
			row.Copy = "—"
		}
		if a.People != nil {
			row.People = p.Num(*a.People)
		}
		if a.Cache == "replica" && p.Operator() {
			row.Sync, row.SyncLabel = true, p.T("apps.copy.sync_label", "app", a.Name)
		}
		p.Apps = append(p.Apps, row)
	}
	h.render.Render(w, http.StatusOK, "apps", p)
}

// consoleColumns say where an application comes from and what the console
// may change in it.
func consoleColumns(p *panelPage, a core.App) (from, changes string) {
	switch {
	case a.NotApplied:
		return p.T("capp.from.console"), p.T("capp.changes.unapplied")
	case a.Origin == core.AppFromConsole:
		return p.T("capp.from.console"), p.T("capp.changes.created")
	case a.Editable:
		return p.T("capp.from.file"), p.T("capp.changes.allowed")
	}
	return p.T("capp.from.file"), p.T("capp.changes.read_only")
}

// copyText says whether an application keeps a copy of the directory.
func copyText(cat *ui.Catalog, mode string) string {
	if key, ok := cacheKeys[mode]; ok {
		return cat.T(key)
	}
	return mode
}

// transitionEnd is the last day of the transition period of an
// application with own passwords.
func transitionEnd(cat *ui.Catalog, a core.App, now time.Time) string {
	t := a.Transition
	switch {
	case t == nil || t.Until == nil || a.Auth != "local":
		return "—"
	case !t.Active:
		return cat.T("overview.apps.ended")
	}
	return cat.Day(*t.Until, now)
}

// loginView is one technical login.
type loginView struct {
	Name, Title, Href string
	DN, Origin        string
	Last, ISO         string
	Failures          string
	// Warn marks failed attempts.
	Warn bool
	// From are the addresses they came from, the latest first; More tells
	// how many are left out.
	From []loginFrom
	More string
}

// loginFrom is one address with refused sign-ins.
type loginFrom struct {
	Address string
	// Text is how many and when the last was; ISO that time.
	Text, ISO string
}

// maxLoginFrom bounds the addresses shown for one technical login.
const maxLoginFrom = 10

// loginsPage is the data of the technical logins of all applications.
type loginsPage struct {
	*panelPage
	Tabs   []navItem
	Logins []loginView
	Since  string
}

func (h *Handler) techLogins(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	list, err := h.core.AdminTechLogins(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := loginsPage{panelPage: base, Tabs: appTabs(base, true)}
	var since time.Time
	for i := range list {
		p.Logins = append(p.Logins, loginOf(p.panelPage, &list[i]))
		since = list[i].Since
	}
	if !since.IsZero() {
		p.Since = p.T("apps.logins.since", "time", p.Catalog().DayTime(since, p.Now))
	}
	h.render.Render(w, http.StatusOK, "logins", p)
}

// originKeys name where a value comes from.
var originKeys = map[string]string{
	core.OriginFile: "apps.origin.file", core.OriginEnvironment: "apps.origin.environment",
	core.OriginDefault: "apps.origin.default", core.OriginConsole: "apps.origin.console",
}

// loginOriginKeys name where a technical login comes from.
var loginOriginKeys = map[string]string{
	core.OriginFile: "apps.logins.from_file", core.OriginEnvironment: "apps.logins.from_environment",
	core.OriginConsole: "apps.logins.from_console",
}

// loginOf renders one technical login.
func loginOf(p *panelPage, l *core.TechLogin) loginView {
	cat := p.Catalog()
	v := loginView{Name: l.Profile, Title: l.Title, Href: appHref(l.Profile), DN: l.DN, Origin: l.Origin,
		Last: p.T("apps.logins.never"), Failures: p.Num(l.Failures), Warn: l.Failures > 0}
	if key, ok := loginOriginKeys[l.Origin]; ok {
		v.Origin = p.T(key)
	}
	if l.LastLogin != nil {
		v.Last, v.ISO = lastTech(cat, *l.LastLogin, p.Now), l.LastLogin.UTC().Format(time.RFC3339)
	}
	for i, a := range l.Addresses {
		if i == maxLoginFrom {
			v.More = p.T("apps.logins.from_more", "count", p.Num(len(l.Addresses)-i))
			break
		}
		v.From = append(v.From, loginFrom{Address: a.Address, ISO: a.Last.UTC().Format(time.RFC3339),
			Text: p.T("apps.logins.from_text", "count", p.Num(a.Failures), "time", lastTech(cat, a.Last, p.Now))})
	}
	return v
}

// lastTech writes the last sign-in of a technical login: the time for
// today and yesterday, the date with the time for another day.
func lastTech(cat *ui.Catalog, t, now time.Time) string {
	switch {
	case sameDay(t.Local(), now.Local()):
		return cat.T("apps.logins.today", "time", cat.Clock(t))
	case sameDay(t.Local(), now.Local().AddDate(0, 0, -1)):
		return cat.T("apps.logins.yesterday", "time", cat.Clock(t))
	}
	return cat.DayTime(t, now)
}

// personView is one person of an application.
type personView struct {
	Name   string
	Lines  []string
	Href   string
	Access ui.Chip
	Via    string
}

// fieldView is the rule of one field of an application.
type fieldView struct {
	Name, What, Mask string
}

// appKeyView is one key of an application with its value and where the
// value comes from.
// transitionView is the form of the end of the transition period.
type transitionView struct {
	Last   string
	Stored bool
	Date   string
	Error  string
	Label  string
	// Edit offers the form: vault, the role admin and an end the console
	// decides. Only says what the form does not take: an end later than the
	// one in force.
	Edit bool
	Only []textPart
}

// testView is the form that checks what the application sees, with the
// answer of the last check.
type testView struct {
	Base, Scope, Filter, Attrs string
	Scopes                     []optionView
	Errors                     map[string]string
	Result                     *testResultView
}

// testResultView is what a client of the application would get.
type testResultView struct {
	Summary  string
	Refused  string
	Entries  []testEntryView
	Denied   string
	Ignored  string
	Filter   string
	Requests string
	Decoy    bool
	// Closed: the application gets no data of people, so it finds nobody.
	Closed bool
}

// appKeyView is one attribute of an entry of the answer of a test.
type appKeyView struct {
	Key, Value string
}

// testEntryView is one entry of the answer.
type testEntryView struct {
	DN    string
	Attrs []appKeyView
}

// appPage is the data of the page of one application (SPEC §32.9).
type appPage struct {
	*panelPage
	Name, Heading string
	Port          string
	Crumbs        []crumb
	Who           string
	Searches      []core.Search
	// Kept reports a directory copy: only then the page lists people.
	Kept   bool
	Query  string
	People []personView
	Count  string
	// Inactive leads to the people of the application without access
	// for inactivity (SPEC §34.5); empty when there are none.
	Inactive, InactiveHref string
	// NoTOTP leads to the people without 2FA the application refuses;
	// empty when there are none.
	NoTOTP, NoTOTPHref string
	// Code: the application asks for more than the password, which needs
	// 2FA connected.
	Code bool
	// Repeats tells of an application that repeats a sign-in with a used
	// 2FA code; empty when none was seen.
	Repeats string
	Range   string
	Prev    string
	Next    string
	Fields  []fieldView
	// Transition is nil for an application without own passwords.
	Transition *transitionView
	Tech       *loginView
	Settings   []keyRow
	// Test is the check of what the application sees; nil for a role
	// other than admin.
	Test *testView
	// Console is what the console may do with the application; nil when
	// nothing. NotApplied marks an application of the console that does
	// not apply: the page shows little more than the card.
	Console    *consoleCard
	NotApplied bool
	// Closed marks an application that gets no data of people; nil when it
	// does (SPEC §47.5).
	Closed *closedView
	// Guide explains the ways people confirm sign-ins: until the
	// administrator closes it, and by the link next to approve_mode.
	// GuideNew: not closed yet.
	Guide    []guideWay
	GuideNew bool
	// Record is the address of the recording of the requests of the
	// application: for the role admin.
	Record string
}

// appState is what an action adds to the page of an application.
type appState struct {
	// DateError marks a date that was refused.
	DateError bool
	Test      *testView
}

func (h *Handler) app(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	in := r.URL.Query()
	name := in.Get("name")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.appPage(w, r, base, name, appState{}, http.StatusOK)
}

// appPage writes the page of an application.
func (h *Handler) appPage(w http.ResponseWriter, r *http.Request, base *panelPage, name string, st appState, status int) {
	in := r.URL.Query()
	q := strings.TrimSpace(in.Get("q"))
	page := 1
	if v := in.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1<<20 {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		page = n
	}
	if len(q) > maxSearchLen {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	a, err := h.core.AdminApp(r.Context(), base.who, name)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := appPage{panelPage: base, Name: a.Name, Heading: a.Name, Port: ports(a.Listen), Query: q, Kept: a.Cache == "replica",
		Searches: a.Selection.Searches}
	if a.Title != "" {
		p.Heading = a.Title
	}
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Crumbs = []crumb{{Href: pathApps, Text: p.T("apps.title")}, {Text: p.Heading}}
	p.Console = cardOf(p.panelPage, &a)
	p.Closed = p.closedOf(a.Name, a.Closed, a.Console.Editable)
	if a.NotApplied {
		p.NotApplied = true
		h.render.Render(w, status, "app", p)
		return
	}
	p.Who = whoText(p.panelPage, &a.Selection)
	p.Code = secondFactors[a.SecondFactor] != ""
	if x := a.RepeatedCodes; x != nil {
		p.Repeats = p.T("apps.repeats.seen", "refusals", p.Num(x.Refusals), "people", p.Num(x.People), "time", p.Catalog().DayTime(x.Last, p.Now))
	}
	if p.Kept {
		if !h.appPeople(w, r, &p, q, page) {
			return
		}
	}
	for _, f := range a.Fields {
		p.Fields = append(p.Fields, fieldOf(p.panelPage, f))
	}
	p.Transition = transitionOf(p.panelPage, a.App, st.DateError, r)
	if a.TechLogin != nil {
		v := loginOf(p.panelPage, a.TechLogin)
		p.Tech = &v
	}
	p.Settings = p.appKeyRows(a.Settings)
	// Without the answer of the core (no store, a locked one) the page
	// offers the explanation by its link only.
	if seen, err := h.core.AdminGuides(r.Context(), p.who); err == nil {
		p.GuideNew = !slices.Contains(seen, core.GuideApproveMode)
	}
	if p.GuideNew || in.Get(keyGuide) == core.GuideApproveMode {
		for _, way := range []string{"after", "ahead"} {
			p.Guide = append(p.Guide, guideWay{Value: way, Name: p.T("apps.guide." + way + ".name"), Text: p.T("apps.guide." + way + ".text")})
		}
	}
	if p.Admin() {
		p.Record = recordHref(p.Name)
		p.Test = st.Test
		if p.Test == nil {
			p.Test = &testView{Scope: "sub"}
		}
		p.Test.Scopes = scopeOptions(p.panelPage, p.Test.Scope)
	}
	h.render.Render(w, status, "app", p)
}

// guideWay is one value of approve_mode in its explanation.
type guideWay struct{ Value, Name, Text string }

// guideSeen closes the explanation of the ways people confirm sign-ins for
// the administrator of the session.
func (h *Handler) guideSeen(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "apps.title")
	if !ok {
		return
	}
	name := field(r, "name")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if err := h.core.AdminGuideSeen(r.Context(), p.who, core.GuideApproveMode); err != nil {
		h.refused(w, r, err)
		return
	}
	web.Redirect(w, appHref(name))
}

// appPeople fills the people of an application; false when the refusal
// is written.
func (h *Handler) appPeople(w http.ResponseWriter, r *http.Request, p *appPage, q string, page int) bool {
	list, err := h.core.AdminUsers(r.Context(), p.who, core.UserQuery{Q: q, Filter: core.FilterAll, App: p.Name, Page: page, PerPage: appPeoplePerPage})
	if err != nil {
		h.refused(w, r, err)
		return false
	}
	cat := p.Catalog()
	p.Count = p.T("apps.people.count", "n", p.Num(list.Total))
	if n := list.Counts[core.FilterInactive]; n > 0 {
		p.Inactive, p.InactiveHref = p.T("apps.people.inactive", "n", p.Num(n)), usersHref(q, core.FilterInactive, p.Name, 1)
	}
	if n := list.Counts[core.FilterNoTOTP]; n > 0 && p.Code {
		p.NoTOTP, p.NoTOTPHref = p.T("apps.people.no_totp", "n", p.Num(n)), usersHref(q, core.FilterNoTOTP, p.Name, 1)
	}
	for i := range list.Users {
		u := &list.Users[i]
		v := personView{Name: u.Account, Lines: fieldLines(u), Href: cardHref(u.DN), Access: inactiveAccess(cat, u, p.Name, accessChip(cat, u, p.Now))}
		if p.Standalone() && u.ID != "" {
			v.Href = dirUserHref(u.ID)
		}
		for _, ua := range u.Apps {
			if ua.Profile == p.Name {
				v.Via = viaShort(p.panelPage, ua)
			}
		}
		p.People = append(p.People, v)
	}
	if n := len(list.Users); n > 0 {
		from := (list.Page-1)*list.PerPage + 1
		p.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+n-1), "total", p.Num(list.Total))
		if list.Page > 1 {
			p.Prev = appPeopleHref(p.Name, q, list.Page-1)
		}
		if from+n-1 < list.Total {
			p.Next = appPeopleHref(p.Name, q, list.Page+1)
		}
	}
	return true
}

// fieldLines are the first two fields of user_fields under the name of
// a person (SPEC §32.10).
func fieldLines(u *core.User) []string {
	var out []string
	for _, f := range u.Fields {
		if len(out) == 2 {
			break
		}
		if len(f.Values) > 0 && f.Values[0] != "" {
			out = append(out, f.Values[0])
		}
	}
	return out
}

// whoText says in words who an application includes.
func whoText(p *panelPage, s *core.Selection) string {
	bases := make([]string, 0, len(s.Sources))
	filtered := false
	for _, src := range s.Sources {
		bases = append(bases, src.Base)
		filtered = filtered || src.Filter != ""
	}
	var parts []string
	switch {
	case len(bases) == 0:
		parts = append(parts, p.T("apps.who.everyone"))
	case len(bases) == 1:
		parts = append(parts, p.T("apps.who.subtree", "base", bases[0]))
	default:
		parts = append(parts, p.T("apps.who.subtrees", "bases", strings.Join(bases, "; ")))
	}
	var with []string
	switch {
	case len(s.Groups) == 1 && s.Nested:
		with = append(with, p.T("apps.who.group_nested", "group", groupName(s.Groups[0])))
	case len(s.Groups) == 1:
		with = append(with, p.T("apps.who.group", "group", groupName(s.Groups[0])))
	case len(s.Groups) > 1:
		with = append(with, p.T("apps.who.groups", "groups", groupNames(s.Groups)))
	}
	if len(s.AnyGroups) > 0 {
		with = append(with, p.T("apps.who.any_group", "groups", groupNames(s.AnyGroups)))
	}
	if len(s.Conditions) > 0 {
		with = append(with, p.T("apps.who.conditions", "filter", strings.Join(s.Conditions, " ")))
	}
	if len(with) > 0 {
		parts[0] = p.T("apps.who.with", "who", parts[0], "what", strings.Join(with, " "+p.T("apps.who.and")+" "))
	}
	text := p.T("apps.who.sentence", "text", parts[0])
	if filtered {
		text += " " + p.T("apps.who.source_filters")
	}
	if s.Exclude != "" {
		text += " " + p.T("apps.who.exclude", "filter", s.Exclude)
	}
	if s.DisabledExcluded {
		text += " " + p.T("apps.who.disabled")
	}
	return text
}

// groupName is the short name of a group: the value of its first RDN.
func groupName(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	if _, v, ok := strings.Cut(first, "="); ok && v != "" {
		return v
	}
	return dn
}

func groupNames(dns []string) string {
	names := make([]string, 0, len(dns))
	for _, dn := range dns {
		names = append(names, groupName(dn))
	}
	return strings.Join(names, ", ")
}

// viaShort says in one line how a person is included in an application.
func viaShort(p *panelPage, a core.UserApp) string {
	switch a.Via {
	case core.ViaGroup:
		return p.T("apps.via.group_short", "group", groupName(a.ViaDN))
	case core.ViaSubtree:
		return p.T("apps.via.subtree_short", "base", a.ViaDN)
	case core.ViaSource:
		return p.T("apps.via.source_short", "base", a.ViaDN)
	}
	return p.T("apps.via.filter")
}

// fieldOf says what an application gets for one field.
func fieldOf(p *panelPage, f core.FieldRule) fieldView {
	v := fieldView{Name: f.Name, What: p.T("apps.field.same")}
	switch {
	case f.Mask != "":
		v.What, v.Mask = p.T("apps.field.mask"), f.Mask
	case f.Computed:
		v.What = p.T("apps.field.computed")
	case f.From != "":
		v.What = p.T("apps.field.from", "attr", f.From)
	}
	return v
}

// transitionOf describes the transition period of an application with
// own passwords; nil for another application.
func transitionOf(p *panelPage, a core.App, refused bool, r *http.Request) *transitionView {
	t := a.Transition
	if t == nil || a.Auth != "local" || !p.Vault() {
		return nil
	}
	v := &transitionView{Stored: t.Overridden && t.Editable, Label: p.T("apps.date.label", "app", a.Name), Last: p.T("apps.date.none"),
		Edit: p.Vault() && p.Admin() && t.Editable}
	if v.Edit && !t.Later {
		v.Only = p.codeText("apps.date.only_earlier", map[string]string{"key": "profile." + a.Name + `.console = "edit"`})
	}
	if t.Until != nil {
		v.Date = dateValue(*t.Until)
		v.Last = p.T("apps.date.last", "date", p.Catalog().DayYear(*t.Until))
		if !t.Active {
			v.Last = p.T("apps.date.ended", "date", p.Catalog().DayYear(*t.Until))
		}
	}
	if refused {
		v.Error = p.T("apps.date.error")
		if s := r.PostForm.Get("until"); len(s) <= len(dateLayout) {
			v.Date = s
		}
	}
	return v
}

// scopeOptions are the scopes of the search of the check.
func scopeOptions(p *panelPage, current string) []optionView {
	out := make([]optionView, 0, 3)
	for _, s := range []struct{ value, key string }{{"sub", "apps.test.scope_sub"}, {"one", "apps.test.scope_one"}, {"base", "apps.test.scope_base"}} {
		out = append(out, optionView{Value: s.value, Label: p.T(s.key), Checked: s.value == current})
	}
	return out
}

func (h *Handler) appTest(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "apps.title")
	if !ok {
		return
	}
	name := r.PostForm.Get("app")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	tv := &testView{Base: strings.TrimSpace(r.PostForm.Get("base")), Scope: r.PostForm.Get("scope"),
		Filter: strings.TrimSpace(r.PostForm.Get("filter")), Attrs: strings.TrimSpace(r.PostForm.Get("attrs")), Errors: map[string]string{}}
	req, ok := testRequest(p, tv)
	if !ok {
		h.appPage(w, r, p, name, appState{Test: tv}, http.StatusUnprocessableEntity)
		return
	}
	var res core.AppTestResult
	switch h.run(w, r, p, appHref(name), func() (err error) {
		res, err = h.core.AdminAppTest(r.Context(), p.who, name, req)
		return err
	}) {
	case done:
		tv.Result = testResultOf(p, &res)
		h.appPage(w, r, p, name, appState{Test: tv}, http.StatusOK)
	case invalid:
		tv.Errors["filter"] = p.T("apps.test.filter_error")
		h.appPage(w, r, p, name, appState{Test: tv}, http.StatusUnprocessableEntity)
	case answered:
	}
}

// testRequest checks the form of the check; the messages of the refused
// values go to tv.Errors.
func testRequest(p *panelPage, tv *testView) (core.AppTest, bool) {
	req := core.AppTest{Base: tv.Base, Scope: tv.Scope, Filter: tv.Filter}
	if tv.Scope != "sub" && tv.Scope != "one" && tv.Scope != "base" {
		tv.Scope, req.Scope = "sub", "sub"
	}
	if len(tv.Base) > maxTestBase {
		tv.Errors["base"] = p.T("apps.test.base_error")
	}
	if tv.Filter == "" || len(tv.Filter) > maxTestFilter || !strings.HasPrefix(tv.Filter, "(") {
		tv.Errors["filter"] = p.T("apps.test.filter_error")
	}
	attrs := strings.FieldsFunc(tv.Attrs, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
	if len(attrs) > maxTestAttrs {
		tv.Errors["attrs"] = p.T("apps.test.attrs_error", "n", maxTestAttrs)
	}
	req.Attrs = attrs
	return req, len(tv.Errors) == 0
}

// testResultOf renders the answer of a check.
func testResultOf(p *panelPage, res *core.AppTestResult) *testResultView {
	v := &testResultView{Summary: p.N("apps.test.found", len(res.Entries)), Filter: res.EffectiveFilter,
		Requests: p.N("apps.test.requests", res.UpstreamQueries), Decoy: res.Honeytoken != "", Closed: res.Closed}
	if res.ResultCode != 0 {
		v.Refused = p.T("apps.test.refused", "code", res.ResultCode)
	}
	if len(res.DeniedAttrs) > 0 {
		v.Denied = strings.Join(res.DeniedAttrs, ", ")
	}
	if len(res.DeniedTerms) > 0 {
		v.Ignored = strings.Join(res.DeniedTerms, " ")
	}
	for _, e := range res.Entries {
		ev := testEntryView{DN: e.DN}
		names := make([]string, 0, len(e.Attrs))
		for n := range e.Attrs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			ev.Attrs = append(ev.Attrs, appKeyView{Key: n, Value: strings.Join(e.Attrs[n], ", ")})
		}
		v.Entries = append(v.Entries, ev)
	}
	return v
}
