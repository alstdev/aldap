package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

const (
	// usersPerPage is the size of a page of the list of users.
	usersPerPage = 25
	// maxSearchLen bounds the search text of the list.
	maxSearchLen = 128
	// purposePassword marks the link for setting a password,
	// purposeConsole the link for signing in to the console.
	purposePassword = "password"
	purposeConsole  = "console"
)

// filterKeys are the filters of the list in the order of the page.
var filterKeys = []struct{ value, key string }{
	{core.FilterAll, "users.filter.all"},
	{core.FilterBlocked, "users.filter.blocked"},
	{core.FilterDisabled, "users.filter.disabled"},
	{core.FilterNoPassword, "users.filter.no_password"},
	{core.FilterNoTOTP, "users.filter.no_totp"},
	{core.FilterLocked, "users.filter.locked"},
	{core.FilterMovedNoPassword, "users.filter.moved_no_password"},
	{core.FilterInactive, "users.filter.inactive"},
}

// filterView is one filter of the list with its count.
type filterView struct {
	Href    string
	Label   string
	Current bool
}

// userView is one row of the list of users.
type userView struct {
	Name string
	// Sub is the second line under the name, when it says more; Lines
	// are the first two fields of user_fields in its place.
	Sub    string
	Lines  []string
	Apps   string
	Href   string
	Access ui.Chip
	// AccessNote says who blocked the account and when.
	AccessNote string
	Password   string
	App        string
	LastSignIn string
	LastISO    string
	OpenLabel  string
}

// usersPage is the data of the list of users (SPEC §21.3).
type usersPage struct {
	*panelPage
	Query   string
	Filter  string
	Filters []filterView
	// App is the application the list is narrowed to; AppOptions are
	// the choices of the field.
	App        string
	AppOptions []optionView
	Users      []userView
	// Codes: the list shows who has connected 2FA, to the roles that see
	// the weak points of people: with own passwords, and in every mode
	// while an application asks for a 2FA code.
	Codes bool
	// Syncs are the applications whose copy of the directory a role that
	// has no page of the application refreshes here.
	Syncs []optionView
	Range string
	Prev  string
	Next  string
}

// usersHref writes the address of the list with a search, a filter, an
// application and a page; the defaults are left out.
func usersHref(q, filter, app string, page int) string {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if app != "" {
		v.Set("app", app)
	}
	if filter != "" && filter != core.FilterAll {
		v.Set("filter", filter)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return pathUsers
	}
	return pathUsers + "?" + v.Encode()
}

// cardHref writes the address of the card of an account, named by its DN or
// its key: an account name may exist in two directories.
func cardHref(account string) string {
	return pathUser + "?" + url.Values{"account": {account}}.Encode()
}

// userQuery reads the search, the filter and the page of the list from
// its address; false for an address the page never links.
func userQuery(in url.Values, p *panelPage) (core.UserQuery, bool) {
	q := core.UserQuery{Q: strings.TrimSpace(in.Get("q")), Filter: in.Get("filter"), App: in.Get("app"), Page: 1, PerPage: usersPerPage}
	if len(q.Q) > maxSearchLen || len(q.App) > 128 {
		return q, false
	}
	known := q.Filter == ""
	for _, f := range filterKeys {
		known = known || f.value == q.Filter
	}
	// Without own passwords nothing tells who has none; only the own
	// directory has moved users. Who has no 2FA is for the role operator
	// and above, a moved user without a password for admin (SPEC §42.1).
	switch q.Filter {
	case core.FilterNoPassword, core.FilterInactive:
		known = p.Vault()
	case core.FilterMovedNoPassword:
		known = p.Standalone() && p.Admin()
	case core.FilterNoTOTP:
		known = p.Operator()
	}
	if !known {
		return q, false
	}
	if q.Filter == "" {
		q.Filter = core.FilterAll
	}
	if v := in.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1<<20 {
			return q, false
		}
		q.Page = n
	}
	return q, true
}

func (h *Handler) users(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "users.title")
	if !ok {
		return
	}
	q, ok := userQuery(r.URL.Query(), base)
	if !ok {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	apps, err := h.core.AdminAppNames(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	list, err := h.core.AdminUsers(r.Context(), base.who, q)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	// Who blocked an account is on the block, not on the account.
	blocks := map[string]core.Block{}
	if list.Counts[core.FilterBlocked] > 0 {
		all, err := h.core.AdminBlocks(r.Context(), base.who)
		if err != nil && !errors.Is(err, core.ErrConflict) {
			h.refused(w, r, err)
			return
		}
		for _, b := range all {
			blocks[b.Key] = b
		}
	}
	p := usersPage{panelPage: base, Query: q.Q, Filter: q.Filter, App: q.App, AppOptions: appOptions(base, apps, q.App)}
	_, codes := list.Counts[core.FilterNoTOTP]
	p.Codes = p.Operator() && (codes || p.Vault())
	p.syncs(apps)
	p.filters(q, list.Counts)
	for i := range list.Users {
		u := &list.Users[i]
		v := p.row(u)
		v.Access = inactiveAccess(p.Catalog(), u, q.App, v.Access)
		if b, ok := blocks[u.Key]; ok && u.Blocked {
			v.AccessNote = p.T("users.blocked_by", "by", b.By, "date", p.Catalog().Day(b.Created, p.Now))
		}
		p.Users = append(p.Users, v)
	}
	if n := len(list.Users); n > 0 {
		from := (list.Page-1)*list.PerPage + 1
		p.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+n-1), "total", p.Num(list.Total))
		if list.Page > 1 {
			p.Prev = usersHref(q.Q, q.Filter, q.App, list.Page-1)
		}
		if from+n-1 < list.Total {
			p.Next = usersHref(q.Q, q.Filter, q.App, list.Page+1)
		}
	}
	h.render.Render(w, http.StatusOK, "users", p)
}

// syncs offers the refresh of the copies of the applications to an
// operator; an administrator has it on the page of the applications.
func (p *usersPage) syncs(apps []core.AppName) {
	if !p.Operator() || p.Admin() {
		return
	}
	for _, a := range apps {
		if a.Copy {
			p.Syncs = append(p.Syncs, optionView{Value: a.Name, Label: orName(a.Title, a.Name)})
		}
	}
}

// filters are the filters of the list with their counts.
func (p *usersPage) filters(q core.UserQuery, counts map[string]int) {
	for _, f := range filterKeys {
		n, counted := counts[f.value]
		// Moved users without a password and the accounts locked for
		// inactivity are a filter while there are any.
		if !counted || ((f.value == core.FilterMovedNoPassword || f.value == core.FilterInactive) && n == 0 && q.Filter != f.value) {
			continue
		}
		p.Filters = append(p.Filters, filterView{Href: usersHref(q.Q, f.value, q.App, 1),
			Label: p.T("users.filter.count", "name", p.T(f.key), "n", p.Num(n)), Current: f.value == q.Filter})
	}
}

// appOptions are the choices of the application of the list: all, then
// each application by its name and its name for people.
func appOptions(p *panelPage, apps []core.AppName, current string) []optionView {
	out := make([]optionView, 0, len(apps)+1)
	out = append(out, optionView{Label: p.T("users.app_all"), Checked: current == ""})
	for _, a := range apps {
		label := a.Name
		if a.Title != "" {
			label = p.T("users.app_option", "name", a.Name, "title", a.Title)
		}
		out = append(out, optionView{Value: a.Name, Label: label, Checked: a.Name == current})
	}
	return out
}

// row renders one account of the list.
func (p *usersPage) row(u *core.User) userView {
	cat := p.Catalog()
	v := userView{Name: u.Account, Sub: userSub(u), Lines: fieldLines(u), Href: cardHref(u.DN), OpenLabel: p.T("users.open_label", "name", u.Account),
		Apps: "—"}
	if len(v.Lines) > 0 {
		v.Sub = ""
	}
	if len(u.Apps) > 0 {
		names := make([]string, 0, len(u.Apps))
		for _, a := range u.Apps {
			names = append(names, a.Profile)
		}
		v.Apps = strings.Join(names, ", ")
	}
	if p.Standalone() && u.ID != "" {
		v.Href = dirUserHref(u.ID)
	}
	v.Access = accessChip(cat, u, p.Now)
	v.Password, v.App = "—", "—"
	if !u.Restricted {
		v.Password = passwordText(cat, u, p.Now)
	}
	switch {
	case u.TOTP:
		v.App = p.T("users.app.connected")
	case u.NoTOTP:
		v.App = p.T("users.app.needed")
	}
	v.LastSignIn, v.LastISO = lastSignIn(cat, u, p.Now)
	return v
}

// userSub is the second line of an account: the UPN, or the DN when the
// account has no other name.
func userSub(u *core.User) string {
	switch {
	case u.UPN != "" && u.UPN != u.Account:
		return u.UPN
	case u.DN != u.Account:
		return u.DN
	}
	return ""
}

// accessKeys are the texts of the access states of the directory.
var accessKeys = map[string]string{
	core.AccessDisabled: "users.access.disabled",
	core.AccessExpired:  "users.access.expired",
	core.AccessLockedAD: "users.access.locked_ad",
	core.AccessGone:     "users.access.gone",
	core.AccessLeft:     "users.access.left",
}

// accessChip says whether an account can sign in: a block here first, then a
// decision it waits for, the state in the directory and a temporary lock.
func accessChip(cat *ui.Catalog, u *core.User, now time.Time) ui.Chip {
	switch {
	case u.Blocked:
		return ui.Chip{Kind: "bad", Text: cat.T("users.access.blocked")}
	case u.Held:
		return ui.Chip{Kind: "bad", Text: cat.T("users.access.held")}
	case u.Access != core.AccessOK:
		key, ok := accessKeys[u.Access]
		if !ok {
			key = "users.access.disabled"
		}
		return ui.Chip{Text: cat.T(key)}
	case u.InactiveAccount:
		return ui.Chip{Kind: "bad", Text: cat.T("users.access.inactive")}
	case u.Locked && u.LockedUntil != nil:
		return ui.Chip{Kind: "warn", Icon: "clock", Text: cat.T("users.access.locked_until", "time", cat.ClockOrDay(*u.LockedUntil, now))}
	case u.Locked:
		return ui.Chip{Kind: "warn", Icon: "clock", Text: cat.T("users.access.locked")}
	}
	return ui.Chip{Kind: "ok", Text: cat.T("users.access.active")}
}

// passwordText describes the own password of an account.
func passwordText(cat *ui.Catalog, u *core.User, now time.Time) string {
	switch {
	case u.Link != nil && u.Link.Purpose == purposePassword:
		return cat.T("users.password.link", "time", cat.ClockOrDay(u.Link.Expires, now))
	case u.OwnPassword && u.PasswordSet != nil:
		return cat.T("users.password.set_ago", "ago", cat.Ago(now.Sub(*u.PasswordSet)))
	case u.OwnPassword:
		return cat.T("users.password.set")
	}
	return cat.T("users.password.none")
}

// passwordOrigins are the notes of the passwords moved from another
// directory.
var passwordOrigins = map[string]string{core.ViaCapture: "user.password.captured", core.ViaImport: "user.password.moved"}

// passwordNote says where the own password came from and whether the
// user must change it; for a moved user without one, until when signing
// in with the password of the directory server keeps it here.
func passwordNote(cat *ui.Catalog, card *core.UserCard, now time.Time) string {
	u := &card.User
	if !u.OwnPassword {
		if card.Moved && card.CaptureUntil != nil && card.CaptureUntil.After(now) {
			return cat.T("user.password.capture_until", "date", cat.DayYear(*card.CaptureUntil))
		}
		return ""
	}
	pw := card.Password
	if pw == nil {
		return ""
	}
	var parts []string
	if key, ok := passwordOrigins[pw.Via]; ok {
		parts = append(parts, cat.T(key))
	}
	if pw.MustChange && pw.Required == "" {
		parts = append(parts, cat.T("user.password.must_note"))
	}
	if note := markNote(cat, pw.PasswordMarks); note != "" {
		parts = append(parts, note)
	}
	return strings.Join(parts, " ")
}

// lastSignIn describes the last sign-in the event buffer still holds.
func lastSignIn(cat *ui.Catalog, u *core.User, now time.Time) (text, iso string) {
	last, failed := u.LastLogin, false
	if u.LastFailure != nil && (last == nil || u.LastFailure.After(*last)) {
		last, failed = u.LastFailure, true
	}
	if last == nil {
		return cat.T("users.last.never"), ""
	}
	when := cat.Day(*last, now)
	if sameDay(*last, now) {
		when = cat.DayTime(*last, now)
	}
	if failed {
		when = cat.T("users.last.failed", "when", when)
	}
	return when, ui.ISO(*last)
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Local().Date()
	by, bm, bd := b.Local().Date()
	return ay == by && am == bm && ad == bd
}

// lockView is one temporary lock.
type lockView struct {
	Kind   string
	Target string
	Key    string
	Href   string
	Until  string
	ISO    string
	Reason string
	App    string
	// Where names where a lock of every application applies; Place
	// names where any lock of an account applies, for the card.
	Where   string
	Place   string
	Summary string
	// Label names the lock for the button that removes it.
	Label string
	// Unlock marks the first lock of an account on the card: one
	// button removes every lock of the account.
	Unlock bool
	// Scope is where the lock applies (app, all, directory; empty for an
	// older lock of an address); PlaceLabel names the button that
	// removes this lock alone on the card.
	Scope      string
	PlaceLabel string
	// AdminOnly: an administrator set the lock and the person who looks is
	// none, so the page offers no button.
	AdminOnly bool
}

// historyView is one row of the history of an account.
type historyView struct {
	Time string
	ISO  string
	Who  string
	// Account is true when Who is the name of an account.
	Account bool
	Text    string
	// at orders the rows of two histories.
	at time.Time
}

// Forms of the card that are shown open.
const (
	openBlock = "block"
	openApp   = "app"
	// openPassword shows the confirmation of the removal of the own
	// password.
	openPassword = "password"
)

// cardState is what an action adds to the card of an account.
type cardState struct {
	// Open names the form shown open: openBlock or openApp.
	Open string
	// Link is a link created by this very request.
	Link *core.Link
	// Reason and Until are the values of the block form, with the
	// messages of the values that were refused.
	Reason, Until           string
	ReasonError, UntilError string
	// LogPage is the page of the log of actions with personal data.
	LogPage int
	// Profile is the application whose password the open confirmation
	// revokes; "" with openAppPasswords: every password. With
	// openRequire it is the application of RequireKind core.AgeKindApp.
	Profile string
	// RequireKind is the kind of the password whose change the open
	// confirmation requires (openRequire).
	RequireKind string
}

// userPage is the data of the card of an account (SPEC §21.3).
type userPage struct {
	*panelPage
	cardState
	Name string
	Sub  string
	// DN names the account in the forms of the card.
	DN        string
	Href      string
	State     *ui.Chip
	Directory string
	// DirectoryOK is false for an account the directory refuses.
	DirectoryOK bool
	Checked     string
	Here        string
	BlockNote   string
	// Held: the account waits for a decision about its name.
	Held    bool
	Blocked bool
	// BlockRefused says why an operator does not block or unblock the
	// account: it has a role in the console, or an administrator set the
	// block (SPEC §43.11). Empty for whoever may.
	BlockRefused string
	Locks        []lockView
	// Inactivity are the locks for inactivity of the account and its
	// applications and those that come within the warning period.
	Inactivity []cardInactiveView
	Password   string
	// PasswordMarks mark a password the user must change and one found
	// in the list of breached passwords.
	PasswordMarks []ui.Chip
	// RequireMain opens the confirmation of «Require a change» of the
	// own password; empty when the card offers none. RequireForm is the
	// confirmation open on the card (SPEC §31.9).
	RequireMain string
	// RemovePassword offers to remove the own password (SPEC §35.7).
	RemovePassword bool
	RequireForm    *requireForm
	// PasswordNote says where the password came from.
	PasswordNote string
	// HasLink reports a valid link for setting the password.
	HasLink bool
	// LinkAdminOnly reports an account with a role in the panel seen by
	// somebody below the role admin: only that role creates its password
	// link (SPEC §18.5) and sees the state of its password (SPEC §43.11).
	LinkAdminOnly bool
	App           string
	// Connected reports a connected authenticator app; AppAdminOnly an
	// account with a role in the console seen by an operator: only the
	// role admin resets its app (SPEC §32.1).
	Connected    bool
	AppAdminOnly bool
	// AppCard shows the authenticator app of an account without a role:
	// always with own passwords, in proxy mode only for an account that
	// signs in with a 2FA code. AppByLink: the app is connected with a
	// link, HasAppLink reports a valid one and AppLink how long it works
	// (SPEC §35.4).
	AppCard, AppByLink, HasAppLink bool
	AppLink                        string
	// Console is the console sign-in of an account with a role; nil for
	// another account.
	Console *consoleView
	// Left reports an account with traces of activity that left every
	// copy: its card offers no password or app actions.
	Left bool
	// AppPasswords are the passwords of the applications of the account;
	// AppUnused reports one the application no longer takes, RevokeTitle
	// names the application of the open confirmation.
	AppPasswords []userAppPasswordView
	AppUnused    bool
	RevokeTitle  string
	History      []historyView
	// SignIns are the newest sign-ins of the account (SPEC §38.5);
	// SignInsBuffer: the history is not kept, they are the recent events
	// in memory; SignInsHref lists every sign-in of the account.
	SignIns       []signinRow
	SignInsBuffer bool
	SignInsHref   string
	// AppRequired and AppBreached report a password of an application
	// that must be changed and one found in the list of breached
	// passwords: the section explains the marks.
	AppRequired, AppBreached bool
	// Created is the link this request created, shown once;
	// ConsoleCreated the same for a console link, AppCreated for a link
	// for connecting the app.
	Created        *linkView
	ConsoleCreated *linkView
	AppCreated     *linkView
	// Today is the earliest day the block form takes.
	Today string
	// Log is the log of actions with personal data; nil without one.
	Log *logView
	// Fields are the attributes of user_fields from the directory
	// copies; Apps the applications of the account and how it is
	// included (SPEC §32.9, §32.10).
	Fields []fieldValueView
	Apps   []userAppView
}

// fieldValueView is one attribute of user_fields on the card; Raw marks
// an attribute without a name for people, shown as it is called.
type fieldValueView struct {
	Label, Value string
	Raw          bool
}

// userAppView is one application of an account.
type userAppView struct {
	Name, Title, Href string
	Via, Detail       string
}

// fieldLabels name the common attributes of user_fields for people.
var fieldLabels = map[string]string{
	"displayname": "user.field.display_name", "mail": "user.field.mail", "givenname": "user.field.given_name",
	"sn": "user.field.surname", "cn": "user.field.full_name", "title": "user.field.job_title",
	"department": "user.field.department", "company": "user.field.company", "telephonenumber": "user.field.phone",
	"mobile": "user.field.mobile", "employeeid": "user.field.employee_id", "employeenumber": "user.field.employee_id",
	"physicaldeliveryofficename": "user.field.office", "manager": "user.field.manager",
}

// viaKeys say how an account is included in an application.
var viaKeys = map[string]string{
	core.ViaGroup: "user.via.group", core.ViaSubtree: "user.via.subtree", core.ViaSource: "user.via.source", core.ViaFilter: "user.via.filter",
}

// directoryData fills the attributes and the applications of a card.
func (p *userPage) directoryData(u *core.User) {
	for _, f := range u.Fields {
		v := fieldValueView{Label: f.Name, Value: strings.Join(f.Values, ", "), Raw: true}
		if key, ok := fieldLabels[strings.ToLower(f.Name)]; ok {
			v.Label, v.Raw = p.T(key), false
		}
		p.Fields = append(p.Fields, v)
	}
	for _, a := range u.Apps {
		v := userAppView{Name: a.Profile, Title: a.Title, Href: appHref(a.Profile), Via: p.T("user.via.filter"), Detail: a.ViaDN}
		if key, ok := viaKeys[a.Via]; ok {
			v.Via = p.T(key)
		}
		p.Apps = append(p.Apps, v)
	}
}

// userEvents are the events an account causes itself.
var userEvents = map[string]bool{
	"bind_ok": true, "bind_fail": true, "bind_blocked": true, "password_set": true, "password_changed": true,
	"password_link_used": true, "totp_enrolled": true, "self_enrolled": true, "totp_self_enrolled": true,
	"web_login_ok": true, "web_login_fail": true, "web_blocked": true, "web_session_ended": true, "browser_learned": true, "browser_removed": true,
}

func (h *Handler) user(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "users.title")
	if !ok {
		return
	}
	in := r.URL.Query()
	account, open := in.Get("account"), in.Get("open")
	logN, logOK := logPage(in)
	profile, kind, profileOK := cardProfile(in, open)
	if account == "" || len(account) > maxAccountLen || (open != "" && open != openBlock && open != openApp && open != openAppPasswords && open != openRequire && open != openPassword) ||
		!logOK || !profileOK {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.card(w, r, base, account, cardState{Open: open, LogPage: logN, Profile: profile, RequireKind: kind}, http.StatusOK)
}

// card writes the card of an account.
func (h *Handler) card(w http.ResponseWriter, r *http.Request, base *panelPage, account string, st cardState, status int) {
	card, err := h.core.AdminUser(r.Context(), base.who, account)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	// In standalone the account is a user of the own directory: its card
	// is the card of the directory.
	if base.Standalone() && card.ID != "" {
		h.dirCard(w, r, base, card.ID, st, dirCardState{}, status)
		return
	}
	u := &card.User
	p := userPage{panelPage: base, cardState: st, Name: u.Account, Sub: userSub(u), DN: u.DN, Href: cardHref(u.DN)}
	p.Title = u.Account + " · " + p.T("brand.name")
	cat := p.Catalog()
	if chip := accessChip(cat, u, p.Now); chip.Kind != "ok" {
		p.State = &chip
	}
	p.Directory = p.T("user.directory.enabled")
	if key, ok := accessKeys[u.Access]; ok {
		p.Directory = p.T(key)
	}
	if card.Checked != nil {
		p.Checked = p.T("user.checked", "ago", cat.Ago(p.Now.Sub(*card.Checked)))
	}
	p.account(&card)
	p.directoryData(u)
	h.console(r, &p, &card)
	p.requireConfirm()
	h.cardLog(r, &p, u.Account, p.Href, st.LogPage, nil)
	h.render.Render(w, status, "user", p)
}

// blockOrigin says why the account is blocked and by whom. A block made
// after the backup the store was restored from comes back without both.
func blockOrigin(cat *ui.Catalog, b *core.Block) (reason, by string) {
	if b.Source == "restore" {
		return cat.T("locks.blocks.restored"), cat.T("user.history.system")
	}
	return b.Reason, b.By
}

// account fills the parts of a card that come from the account: the
// block here, the locks, the password, the authenticator app and the
// history of the account.
func (p *userPage) account(card *core.UserCard) {
	u := &card.User
	cat := p.Catalog()
	p.Blocked, p.DirectoryOK, p.Connected, p.Today = u.Blocked, u.Access == core.AccessOK, u.TOTP, dateValue(p.Now)
	p.Left, p.Held = u.Left != nil, u.Held
	p.Here = p.T("user.here.free")
	if u.Blocked {
		p.Here = p.T("user.here.blocked")
		if b := card.Block; b != nil {
			until := p.T("user.block.forever")
			if b.Until != nil {
				until = p.T("user.block.until", "date", cat.DayTime(*b.Until, p.Now))
			}
			reason, by := blockOrigin(cat, b)
			p.BlockNote = p.T("user.block.note", "by", by, "date", cat.DayTime(b.Created, p.Now), "reason", reason, "until", until)
		}
	}
	switch {
	case p.Admin():
	case card.Restricted:
		p.BlockRefused = p.T("user.block.admin_role")
	case u.Blocked && card.Block != nil && card.Block.AdminOnly:
		p.BlockRefused = p.T("user.block.admin_set")
	}
	// One button removes every lock of a key; not below the role admin
	// when an administrator set one of them.
	unlock := map[string]bool{}
	for _, l := range card.Locks {
		if l.AdminOnly && !p.Admin() {
			unlock[l.Target+"\x00"+l.Key] = true
		}
	}
	for _, l := range card.Locks {
		v := p.lock(l)
		v.Unlock = !unlock[l.Target+"\x00"+l.Key]
		unlock[l.Target+"\x00"+l.Key] = true
		p.Locks = append(p.Locks, v)
	}
	p.Password = passwordText(cat, u, p.Now)
	p.PasswordNote = passwordNote(cat, card, p.Now)
	p.HasLink = u.Link != nil && u.Link.Purpose == purposePassword
	p.LinkAdminOnly = card.Restricted
	p.AppAdminOnly = p.LinkAdminOnly
	p.ownPassword(card)
	p.app(card)
	switch {
	case p.Link != nil && p.Link.Purpose == core.LinkTOTP:
		p.AppCreated = linkOf(p.panelPage, "user.app.link.title", "user.app.link.hint", p.Link, p.Href)
	case p.Link != nil && p.Link.Purpose == purposeConsole:
		p.ConsoleCreated = linkOf(p.panelPage, "admins.link.title", "admins.link.hint", p.Link, p.Href)
	case p.Link != nil:
		p.Created = linkOf(p.panelPage, "user.link.title", "user.link.hint", p.Link, p.Href)
	}
	p.history(card.History)
	p.appPasswords(card.AppPasswords)
	p.inactivity(card)
	p.cardSignins(card)
}

// app fills the authenticator app of an account without a role in the
// console.
func (p *userPage) app(card *core.UserCard) {
	u := &card.User
	p.App = p.T("user.app.none")
	if u.TOTP {
		p.App = p.T("users.app.connected")
	}
	p.AppByLink, p.HasAppLink = card.TOTPByLink, u.TOTPLink != nil
	p.AppCard = !p.Left && p.Operator() && !card.Restricted && card.PanelRole == "" && (p.Vault() || p.AppByLink || p.HasAppLink || u.TOTP || u.NoTOTP)
	if u.TOTPLink != nil {
		p.AppLink = p.T("user.app.link.valid", "time", p.Catalog().ClockOrDay(u.TOTPLink.Expires, p.Now))
	}
}

// history fills the history of an account, the newest event first.
func (p *userPage) history(events []core.Event) {
	cat := p.Catalog()
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		v := historyView{Text: historyText(cat, e), Who: p.T("user.history.system")}
		if by, ok := e.Data["by"].(string); e.Event == "approval_decided" {
			// The channel of the answer, not a person.
			if by == "portal" && e.Account != "" {
				v.Who, v.Account = e.Account, true
			}
		} else if ok && by != "" {
			v.Who, v.Account = by, true
		} else if userEvents[e.Event] && e.Account != "" {
			v.Who, v.Account = e.Account, true
		}
		if t := e.Time(); !t.IsZero() {
			v.ISO, v.Time, v.at = ui.ISO(t), cat.DayTime(t, p.Now), t
		}
		p.History = append(p.History, v)
	}
}

// dateValue writes a day as the value of a date field.
func dateValue(t time.Time) string { return t.Local().Format(dateLayout) }

// historyText describes an event in the history of an account; a lock
// names the address the failed sign-ins came from.
func historyText(cat *ui.Catalog, e core.Event) string {
	if e.Event == "lock" && e.Failures != nil && *e.Failures > 0 && e.ClientIP != "" {
		return cat.N("event.lock_failures_from", *e.Failures, "address", e.ClientIP)
	}
	// Who created a link or asked for a change is in the column of its
	// own.
	switch e.Event {
	case "password_link_created":
		if text := appLinkText(cat, e); text != "" {
			return text
		}
		return cat.T("event.password_link_created")
	case "password_must_change":
		return cat.T(markKey(e))
	}
	return eventText(cat, e)
}

// lock renders a temporary lock for the person who looks at it.
func (p *panelPage) lock(l core.Lock) lockView {
	v := lockOf(p.Catalog(), l, p.Now)
	v.AdminOnly = l.AdminOnly && !p.Admin()
	return v
}

// lockOf renders a temporary lock.
func lockOf(cat *ui.Catalog, l core.Lock, now time.Time) lockView {
	v := lockView{Kind: cat.T("locks.kind.address"), Target: l.Target, Key: l.Key, ISO: ui.ISO(l.Until), Until: cat.ClockOrDay(l.Until, now), Reason: l.Reason,
		Label: cat.T("locks.remove_label", "name", l.Key)}
	if l.Target == core.TargetAccount {
		v.Kind = cat.T("locks.kind.account")
	}
	v.Scope = l.Scope
	if l.Scope == core.ScopeApp || l.Scope == "" {
		v.App = l.Profile
	}
	switch {
	case l.Scope == core.ScopeAll:
		v.Where = cat.T("locks.scope.all")
		v.Place = v.Where
	case l.Scope == core.ScopeDirectory:
		v.Where = cat.T("locks.scope.directory")
		v.Place = v.Where
	case l.Profile != "":
		v.Place = cat.T("user.lock.app", "app", l.Profile)
	}
	if v.Place != "" {
		v.Label = cat.T("locks.remove_label_in", "name", l.Key, "where", v.Place)
		v.PlaceLabel = cat.T("user.unlock_label", "where", v.Place)
	}
	v.Summary = cat.T("user.lock.until", "time", v.Until)
	if l.Failures > 0 {
		v.Summary = cat.N("user.lock.failures", l.Failures, "time", v.Until)
	}
	return v
}
