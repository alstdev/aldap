package admin

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// The changes the console makes to the applications and the notice of
// the values it keeps that do not apply (SPEC §32.11).

// Paths of the applications of the console.
const (
	pathNoticeClose = "/console/notice/close"
	pathNoticeReset = "/console/notice/reset"
	pathAppNew      = "/apps/new"
	pathAppEdit     = "/apps/edit"
	pathAppPassword = "/apps/password"
	pathAppDelete   = "/apps/delete"
	pathAppExport   = "/apps/toml"
)

// Bounds of the values of the forms of an application, as the core
// checks them.
const (
	maxAppName   = 32
	maxAppTitle  = 128
	maxAppDN     = 1024
	maxAppFilter = 4096
	maxAppAttrs  = 64
	// maxBackLen bounds the address a form returns to.
	maxBackLen = 2048
	// maxFingerprint bounds the name of a set of values of the notice.
	maxFingerprint = 64
)

// Fields of the form of an application.
const (
	fName   = "name"
	fTitle  = "title"
	fListen = "listen"
	fBase   = "base"
	fGroup  = "group"
	fFilter = "filter"
	fAttrs  = "attrs"
	fBindDN = "bind_dn"
	fSecond = "second_factor"
	// fPlace and fBasis are where the application keeps the data of people.
	fPlace = "data_location"
	fBasis = "transfer_basis"
)

// appFields are the fields of the form in the order of the page: the
// first refused one takes the focus.
var appFields = []string{fName, fTitle, fListen, fBase, fGroup, fFilter, fAttrs, fPlace, fBasis, fBindDN, fSecond}

// appNameRe is the name of an application of the console.
var appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func (h *Handler) consoleRoutes() {
	h.mux.HandleFunc("POST "+pathNoticeClose, h.noticeClose)
	h.mux.HandleFunc("POST "+pathNoticeReset, h.noticeReset)
	h.mux.HandleFunc("GET "+pathAppNew, h.appNew)
	h.mux.HandleFunc("POST "+pathAppNew, h.appCreate)
	h.mux.HandleFunc("GET "+pathAppEdit, h.appEdit)
	h.mux.HandleFunc("POST "+pathAppEdit, h.appSave)
	h.mux.HandleFunc("POST "+pathAppPassword, h.appPassword)
	h.mux.HandleFunc("POST "+pathAppDelete, h.appDelete)
	h.mux.HandleFunc("GET "+pathAppExport, h.appExport)
}

// textPart is a piece of a text; Code shows it in the font of code.
type textPart struct {
	Text string
	Code bool
}

// codeText renders the message key with the values of code set apart in
// the font of code; args are the other values, as for T.
func (p *panelPage) codeText(key string, code map[string]string, args ...any) []textPart {
	names := make([]string, 0, len(code))
	for name := range code {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, name := range names {
		args = append(args, name, slot+strconv.Itoa(i)+slot)
	}
	var out []textPart
	for i, s := range strings.Split(p.T(key, args...), slot) {
		if i%2 == 1 {
			if n, err := strconv.Atoi(s); err == nil && n < len(names) {
				out = append(out, textPart{Text: code[names[n]], Code: true})
			}
			continue
		}
		if s != "" {
			out = append(out, textPart{Text: s})
		}
	}
	return out
}

// pinnedView is the notice of the values kept that do not apply.
type pinnedView struct {
	Items       [][]textPart
	Fingerprint string
	// Close offers to close the notice: the role admin. Reset offers to take
	// out the values the file or the environment gives too.
	Close, Reset bool
	// Back is the page the notice returns to once closed.
	Back string
}

// unappliedKeys are the texts of the values that do not apply; readOnly
// marks those with a text for a console that only shows.
var unappliedKeys = map[string]struct{ key, readOnly string }{
	core.UnappliedGroup: {"console.pinned.group_ro", "console.pinned.group_ro"}, core.UnappliedTransition: {"console.pinned.transition", "console.pinned.transition_ro"},
	core.UnappliedTwice: {"console.pinned.twice", ""}, core.UnappliedUnknown: {"console.pinned.unknown", ""},
	core.UnappliedEdit: {"console.pinned.edit", "console.pinned.edit_ro"}, core.UnappliedApp: {"console.pinned.app", "console.pinned.app_ro"},
	core.UnappliedAppName: {"console.pinned.app_name", ""}, core.UnappliedAppListen: {"console.pinned.app_listen", ""},
	core.UnappliedInvalid: {"console.pinned.invalid", ""}, core.UnappliedPlaintext: {"console.pinned.plaintext", ""},
	core.UnappliedAPIAddress: {"console.pinned.api_address", ""}, core.UnappliedAPIClosed: {"console.pinned.api_closed", ""},
	core.UnappliedLocked: {"console.pinned.locked", ""},
}

// groupKeys name the groups of settings.
var groupKeys = map[string]string{
	core.GroupPortal: "settings.page.title", core.GroupPolicy: "settings.policy.title", core.GroupGenerator: "settings.generator.title",
	core.GroupLink: "settings.links.title", core.GroupPrivacy: "settings.privacy.title",
}

// pinned fills the notice of the values that do not apply.
func (p *panelPage) pinned(r *http.Request) {
	c := p.sess.Console
	if c == nil || c.Notice == nil || len(c.Notice.Items) == 0 {
		return
	}
	v := &pinnedView{Fingerprint: c.Notice.Fingerprint, Close: p.Admin(), Back: pathHome}
	if r.Method == http.MethodGet {
		v.Back = backOf(r.URL)
	}
	for _, it := range c.Notice.Items {
		v.Items = append(v.Items, p.unappliedText(it))
		v.Reset = v.Reset || v.Close && it.Twice()
	}
	p.Pinned = v
}

// unappliedText says what does not apply and which key of the file lets
// it apply.
func (p *panelPage) unappliedText(it core.Unapplied) []textPart {
	k, ok := unappliedKeys[it.Kind]
	if !ok {
		k.key = "console.pinned.invalid"
	}
	key := k.key
	if it.ReadOnly && k.readOnly != "" {
		key = k.readOnly
	}
	if it.Origin == core.OriginEnvironment {
		key = environmentTexts[it.Kind]
	} else if it.File != nil && it.Stored != nil {
		key = "console.pinned.transition_twice"
	}
	group := it.Group
	if gk, ok := groupKeys[it.Group]; ok {
		group = p.T(gk)
	}
	args := []any{"group", group}
	if it.File != nil && it.Stored != nil {
		file, stored := p.endOf(*it.File), p.endOf(*it.Stored)
		if file == stored { // one day, two times
			file, stored = p.Catalog().DayTime(*it.File, p.Now), p.Catalog().DayTime(*it.Stored, p.Now)
		}
		args = append(args, "file", file, "stored", stored)
	}
	return p.codeText(key, map[string]string{"key": it.Key, "value": it.Value, "app": it.Profile, "keys": strings.Join(it.Keys, ", ")}, args...)
}

// environmentTexts are the texts of the values an environment variable
// decides.
var environmentTexts = map[string]string{
	core.UnappliedTwice: "console.pinned.twice_environment", core.UnappliedTransition: "console.pinned.transition_environment",
}

// endOf is an end of a transition period for a text; the zero time: none.
func (p *panelPage) endOf(t time.Time) string {
	if t.IsZero() {
		return p.T("console.pinned.no_end")
	}
	return p.Catalog().DayYear(t)
}

// backOf is the address of the page shown, without the message of an
// action, to return to.
func backOf(u *url.URL) string {
	q := u.Query()
	q.Del("notice")
	if len(q) == 0 {
		return u.Path
	}
	return u.Path + "?" + q.Encode()
}

// localBack reads the address a form returns to: a path of the panel,
// else the overview.
func localBack(s string) string {
	if s == "" || len(s) > maxBackLen || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n") {
		return pathHome
	}
	u, err := url.Parse(s)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return pathHome
	}
	return s
}

func (h *Handler) noticeClose(w http.ResponseWriter, r *http.Request) {
	h.noticeAction(w, r, "notice-closed", h.core.AdminNoticeClose)
}

func (h *Handler) noticeReset(w http.ResponseWriter, r *http.Request) {
	h.noticeAction(w, r, "notice-reset", h.core.AdminNoticeReset)
}

// noticeAction does one action with the notice shown and returns to the
// page it was on.
func (h *Handler) noticeAction(w http.ResponseWriter, r *http.Request, note string, do func(context.Context, core.Caller, string) error) {
	p, ok := h.action(w, r, "console.pinned.title")
	if !ok {
		return
	}
	fp := r.PostForm.Get("fingerprint")
	if fp == "" || len(fp) > maxFingerprint {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := localBack(r.PostForm.Get("back"))
	err := do(r.Context(), p.who, fp)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(back, note))
	case errors.Is(err, core.ErrForbidden):
		h.Fail(w, r, http.StatusForbidden)
	case errors.Is(err, core.ErrInvalid):
		// The list changed since the page was shown: the page shows the
		// list in force.
		web.Redirect(w, withNotice(back, "changed"))
	default:
		h.refused(w, r, err)
	}
}

// appFormView is the form of an application of the console: a new one,
// or one created earlier.
type appFormView struct {
	*panelPage
	Crumbs  []crumb
	Heading string
	// New: the name is chosen; else Name is fixed.
	New    bool
	Name   string
	Action string
	Back   string
	Values map[string]string
	Listen []optionView
	// TOTP offers the 2FA code: vault and standalone.
	TOTP         bool
	SecondFactor bool
	// Place are the fields of the place of the data of people; nil where the
	// place does not matter: proxy without the personal data section.
	Place      *placeView
	Errors     map[string]string
	FirstError string
	// Alert is a refusal of the values together with the file.
	Alert string
}

// optionsOf lists the free addresses of console_listen as ports.
func optionsOf(p *panelPage, addrs []string, current string) []optionView {
	out := make([]optionView, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, optionView{Value: a, Label: p.T("capp.port_option", "port", ports([]string{a})), Checked: a == current})
	}
	return out
}

// mayCreate starts a page that creates an application: the role admin,
// with console_apps of the file.
func (h *Handler) mayCreate(w http.ResponseWriter, r *http.Request, p *panelPage) bool {
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return false
	}
	if p.sess.Console == nil || !p.sess.Console.Apps {
		web.Redirect(w, withNotice(pathApps, "not-allowed"))
		return false
	}
	return true
}

func (h *Handler) appNew(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "capp.new.title")
	if !ok || !h.mayCreate(w, r, p) {
		return
	}
	form, err := h.core.AdminAppForm(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v := map[string]string{}
	if len(form.Listen) > 0 {
		v[fListen] = form.Listen[0]
	}
	h.appForm(w, p, nil, form, v, false, nil, http.StatusOK)
}

// appFormOf is what the form of an application of the console offers.
func appFormOf(c *core.AppConsole) core.AppForm {
	return core.AppForm{Listen: c.Listen, TOTP: c.TOTP, Place: c.Recipient}
}

// appForm writes the form of an application. app is nil for a new one.
func (h *Handler) appForm(w http.ResponseWriter, base *panelPage, app *core.ConsoleApp, form core.AppForm, values map[string]string,
	second bool, errs map[string]string, status int,
) {
	p := appFormView{panelPage: base, New: app == nil, Values: values, TOTP: form.TOTP, SecondFactor: second, Errors: errs,
		Action: pathAppNew, Back: pathApps}
	p.Crumbs = []crumb{{Href: pathApps, Text: p.T("apps.title")}}
	if app == nil {
		p.Heading = p.T("capp.new.title")
		p.Crumbs = append(p.Crumbs, crumb{Text: p.Heading})
	} else {
		p.Name, p.Action, p.Back = app.Name, pathAppEdit, appHref(app.Name)
		p.Heading = p.T("capp.edit.title", "app", orName(app.Title, app.Name))
		p.Crumbs = append(p.Crumbs, crumb{Href: appHref(app.Name), Text: orName(app.Title, app.Name)}, crumb{Text: p.T("capp.edit.crumb")})
	}
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Listen = optionsOf(base, form.Listen, values[fListen])
	if errs[fieldConfig] != "" {
		p.Alert = errs[fieldConfig]
	}
	for _, f := range appFields {
		if errs[f] != "" {
			p.FirstError = f
			break
		}
	}
	if form.Place {
		p.Place = base.placeFields(valueView{Value: values[fPlace]}, valueView{Value: values[fBasis]}, errs, p.FirstError)
	}
	h.render.Render(w, status, "app_form", p)
}

// fieldConfig names a refusal of the values together with the file.
const fieldConfig = "config"

func orName(title, name string) string {
	if title != "" {
		return title
	}
	return name
}

// appValues reads the form of an application.
func appValues(r *http.Request) (map[string]string, bool) {
	v := map[string]string{}
	for _, f := range appFields {
		if f != fSecond {
			v[f] = strings.TrimSpace(r.PostForm.Get(f))
		}
	}
	return v, r.PostForm.Get(fSecond) != ""
}

// splitAttrs reads the fields an application sees: names separated by
// commas or spaces.
func splitAttrs(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// oneLine reports a text within limit characters on one line.
func oneLine(s string, limit int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit && strings.IndexFunc(s, unicode.IsControl) < 0
}

// checkApp checks the values of the form as the core does, so that the
// form names the field; the core checks them again.
func (p *panelPage) checkApp(v map[string]string, isNew bool, form core.AppForm) map[string]string {
	errs := map[string]string{}
	if isNew {
		n := v[fName]
		if len(n) > maxAppName || !appNameRe.MatchString(n) || strings.HasSuffix(n, "-") {
			errs[fName] = p.T("capp.error.name")
		}
	}
	if v[fTitle] == "" || !oneLine(v[fTitle], maxAppTitle) {
		errs[fTitle] = p.T("capp.error.title")
	}
	if !slices.Contains(form.Listen, v[fListen]) {
		errs[fListen] = p.T("capp.error.listen")
	}
	if v[fBase] == "" || !oneLine(v[fBase], maxAppDN) {
		errs[fBase] = p.T("capp.error.base")
	}
	if !oneLine(v[fGroup], maxAppDN) {
		errs[fGroup] = p.T("capp.error.group")
	}
	if !oneLine(v[fFilter], maxAppFilter) {
		errs[fFilter] = p.T("capp.error.filter")
	}
	attrs := splitAttrs(v[fAttrs])
	if len(attrs) == 0 || len(attrs) > maxAppAttrs || slices.Contains(attrs, "*") {
		errs[fAttrs] = p.T("capp.error.attrs")
	}
	if v[fBindDN] == "" || !oneLine(v[fBindDN], maxAppDN) {
		errs[fBindDN] = p.T("capp.error.bind_dn")
	}
	if form.Place {
		p.checkPlace(v[fPlace], v[fBasis], errs)
		if isNew && v[fPlace] == "" {
			errs[fPlace] = p.T("capp.error.data_location")
		}
	}
	return errs
}

// refusedField turns a refusal of the values by the core into the message
// of its field; false for any other refusal (the role, the 2FA check, a
// missing application), which the page handles as it is. second is the
// value of the 2FA code that was sent: switching off the last one is
// refused for another reason than switching it on.
func (p *panelPage) refusedField(err error, second bool, errs map[string]string) bool {
	var refusal *core.Error
	if !errors.As(err, &refusal) {
		return false
	}
	switch {
	case refusal.Code == "exists":
		errs[fName] = p.T("capp.error.name_taken")
	case !errors.Is(err, core.ErrInvalid):
		return false
	case refusal.Field == fieldConfig:
		errs[fieldConfig] = p.T("capp.error.config")
	case refusal.Field == fSecond && !second:
		errs[fSecond] = p.T("capp.error.second_factor_last")
	case slices.Contains(appFields, refusal.Field):
		errs[refusal.Field] = p.T("capp.error." + refusal.Field)
	default:
		errs[fieldConfig] = p.T("capp.error.config")
	}
	return true
}

// requestOf builds the request of the core from the form.
func requestOf(v map[string]string, second bool) core.AppRequest {
	return core.AppRequest{Name: v[fName], Title: v[fTitle], Listen: v[fListen], Base: v[fBase], Group: v[fGroup], Filter: v[fFilter],
		Attrs: splitAttrs(v[fAttrs]), SecondFactor: second, BindDN: v[fBindDN], DataLocation: v[fPlace], TransferBasis: v[fBasis]}
}

func (h *Handler) appCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "capp.new.title")
	if !ok || !h.mayCreate(w, r, p) {
		return
	}
	form, err := h.core.AdminAppForm(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	v, second := appValues(r)
	second = second && form.TOTP
	if errs := p.checkApp(v, true, form); len(errs) > 0 {
		h.appForm(w, p, nil, form, v, second, errs, http.StatusUnprocessableEntity)
		return
	}
	var pw core.AppPassword
	errs := map[string]string{}
	switch h.run(w, r, p, pathAppNew, func() error {
		var err error
		pw, err = h.core.AdminAppCreate(r.Context(), p.who, requestOf(v, second))
		if p.refusedField(err, second, errs) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		h.passwordPage(w, p, pw, true)
	case invalid:
		h.appForm(w, p, nil, form, v, second, errs, http.StatusUnprocessableEntity)
	case answered:
	}
}

// appPasswordView shows a technical password once.
type appPasswordView struct {
	*panelPage
	Heading  string
	Name     string
	DN       string
	Password string
	Back     string
}

// passwordPage shows the technical password of an application, the only
// time it is given.
func (h *Handler) passwordPage(w http.ResponseWriter, base *panelPage, pw core.AppPassword, created bool) {
	p := appPasswordView{panelPage: base, Name: pw.Name, DN: pw.BindDN, Password: pw.Password, Back: appHref(pw.Name)}
	p.Heading = p.T("capp.password.reissued", "app", pw.Name)
	if created {
		p.Heading = p.T("capp.password.created", "app", pw.Name)
	}
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Notice = ""
	h.render.Render(w, http.StatusOK, "app_password", p)
}

// appEditView is the form of the values the console sets over an
// application of the configuration file.
type appEditView struct {
	*panelPage
	Crumbs  []crumb
	Heading string
	Name    string
	Back    string
	// AppTitle is the title for people.
	AppTitle valueView
	Group    *valueView
	// Second is nil where no 2FA code is asked for: proxy.
	// SecondLabel says what the application asks for while Second is on.
	Second       *valueView
	SecondFactor bool
	SecondLabel  string
	SecretInFile bool
	// Passwords are the passwords an application that checks them itself
	// takes; nil for any other application.
	Passwords *passwordsView
	// Inactive is the lock for inactivity of the application; nil where
	// the console does not set it.
	Inactive *appInactiveView
	// Place are the fields of the place of the data of people; nil for an
	// application that gets none.
	Place      *placeView
	Errors     map[string]string
	FirstError string
	Alert      string
}

// valueView is a value of the form with where it comes from.
type valueView struct {
	Value string
	// Set: the console sets it; Hint says so with the value of the file.
	Set  bool
	Hint string
}

func (h *Handler) appEdit(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	name := r.URL.Query().Get("name")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	a, err := h.core.AdminApp(r.Context(), p.who, name)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	c := a.Console
	if !c.Editable {
		web.Redirect(w, withNotice(appHref(name), "not-allowed"))
		return
	}
	if c.Origin == core.AppFromConsole {
		if c.App == nil {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		h.appForm(w, p, c.App, appFormOf(&c), consoleValues(c.App), c.App.SecondFactor, nil, http.StatusOK)
		return
	}
	h.editPage(w, p, &a, nil, nil, http.StatusOK)
}

// secondLabels are the texts of the second factor the file sets and the
// console switches on and off, where it is not a 2FA code alone.
var secondLabels = map[string]string{"approve": "capp.field.second_approve", "totp_or_approve": "capp.field.second_either"}

// consoleValues are the values of an application of the console in the
// form.
func consoleValues(a *core.ConsoleApp) map[string]string {
	return map[string]string{fName: a.Name, fTitle: a.Title, fListen: a.Listen, fBase: a.Base, fGroup: a.Group, fFilter: a.Filter,
		fAttrs: strings.Join(a.Attrs, ", "), fBindDN: a.BindDN, fPlace: a.DataLocation, fBasis: a.TransferBasis}
}

// editPage writes the form of the values over an application of the
// file. sent holds the values a refused form carried.
func (h *Handler) editPage(w http.ResponseWriter, base *panelPage, a *core.AppPage, sent *core.AppValues, errs map[string]string, status int) {
	h.editPageTyped(w, base, a, sent, nil, errs, status)
}

// editPageTyped writes the form of the values over an application of the
// file; typed holds the fields of days as they were typed (the age of
// the passwords of the application, the lock for inactivity), the others
// take the value of sent or in force.
func (h *Handler) editPageTyped(w http.ResponseWriter, base *panelPage, a *core.AppPage, sent *core.AppValues, typed map[string]string, errs map[string]string, status int) {
	c := a.Console
	heading := orName(a.Title, a.Name)
	p := appEditView{panelPage: base, Name: a.Name, Back: appHref(a.Name), SecretInFile: c.SecretInFile, Errors: errs}
	p.Heading = p.T("capp.edit.title", "app", heading)
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Crumbs = []crumb{{Href: pathApps, Text: p.T("apps.title")}, {Href: appHref(a.Name), Text: heading}, {Text: p.T("capp.edit.crumb")}}
	file, stored := valuesOr(c.File), valuesOr(c.Stored)
	if sent == nil {
		sent = &core.AppValues{}
	}
	p.AppTitle = p.valueOf(strOr(file.Title), stored.Title, sent.Title, p.T("capp.none"))
	if !c.GroupFixed {
		g := p.valueOf(strOr(file.Group), stored.Group, sent.Group, p.T("capp.none"))
		p.Group = &g
	}
	if c.TOTP {
		fileOn := file.SecondFactor != nil && *file.SecondFactor
		on := fileOn
		if stored.SecondFactor != nil {
			on = *stored.SecondFactor
		}
		if sent.SecondFactor != nil {
			on = *sent.SecondFactor
		}
		label, ok := secondLabels[c.SecondFactor]
		if !ok {
			label = "capp.field.second"
		}
		p.SecondLabel = p.T(label)
		v := valueView{Set: stored.SecondFactor != nil, Hint: p.T("capp.from_file")}
		if v.Set {
			v.Hint = p.T("capp.set_here", "value", p.yesNo(fileOn))
		}
		p.Second, p.SecondFactor = &v, on
	}
	if c.Passwords {
		p.Passwords = p.passwordsOf(file, stored, *sent, typed[fAppAge])
	}
	if c.Inactivity {
		p.Inactive = p.inactiveOf(file, stored, *sent, typed)
	}
	if errs[fieldConfig] != "" {
		p.Alert = errs[fieldConfig]
	}
	for _, f := range []string{fTitle, fGroup, fSecond, fPassword, fAppPassword, fAppAge, fInactiveAfter, fInactiveWarning, fInactiveRestore, fPlace, fBasis} {
		if errs[f] != "" {
			p.FirstError = f
			break
		}
	}
	if c.Recipient {
		p.Place = p.filePlace(file, stored, *sent, errs, p.FirstError)
	}
	h.render.Render(w, status, "app_edit", p)
}

// valueOf is a value of the form: the one sent, else the one the console
// sets, else that of the file.
func (p *panelPage) valueOf(file string, stored, sent *string, none string) valueView {
	v := valueView{Value: file, Set: stored != nil, Hint: p.T("capp.from_file")}
	if stored != nil {
		v.Value = *stored
		v.Hint = p.T("capp.set_here", "value", orName(file, none))
	}
	if sent != nil {
		v.Value = *sent
	}
	return v
}

func (p *panelPage) yesNo(b bool) string {
	if b {
		return p.T("settings.yes")
	}
	return p.T("settings.no")
}

func valuesOr(v *core.AppValues) core.AppValues {
	if v == nil {
		return core.AppValues{}
	}
	return *v
}

func strOr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (h *Handler) appSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "apps.title")
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	name := r.PostForm.Get(fName)
	if !profileOK(name) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	a, err := h.core.AdminApp(r.Context(), p.who, name)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	c := a.Console
	if !c.Editable {
		web.Redirect(w, withNotice(appHref(name), "not-allowed"))
		return
	}
	if c.Origin == core.AppFromConsole {
		if c.App == nil {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		h.consoleSave(w, r, p, c)
		return
	}
	h.fileSave(w, r, p, &a)
}

// consoleSave changes an application of the console.
func (h *Handler) consoleSave(w http.ResponseWriter, r *http.Request, p *panelPage, c core.AppConsole) {
	v, second := appValues(r)
	v[fName] = c.App.Name
	second = second && c.TOTP
	if errs := p.checkApp(v, false, appFormOf(&c)); len(errs) > 0 {
		h.appForm(w, p, c.App, appFormOf(&c), v, second, errs, http.StatusUnprocessableEntity)
		return
	}
	errs := map[string]string{}
	switch h.run(w, r, p, appHref(c.App.Name), func() error {
		_, err := h.core.AdminAppUpdate(r.Context(), p.who, c.App.Name, requestOf(v, second))
		if p.refusedField(err, second, errs) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(appHref(c.App.Name), "app-saved"))
	case invalid:
		h.appForm(w, p, c.App, appFormOf(&c), v, second, errs, http.StatusUnprocessableEntity)
	case answered:
	}
}

// fileSave sets the values of the console over an application of the
// file; a button returns one value to that of the file.
func (h *Handler) fileSave(w http.ResponseWriter, r *http.Request, p *panelPage, a *core.AppPage) {
	c := a.Console
	file := valuesOr(c.File)
	req, typed, errs, ok := p.fileValues(r, &c, file)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	reset := r.PostForm.Get("reset")
	if !resetValue(reset, &req, file, &c) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	delete(typed, reset)
	delete(errs, reset)
	if t := strOr(req.Title); t == "" || !oneLine(t, maxAppTitle) {
		errs[fTitle] = p.T("capp.error.title")
	}
	if req.Group != nil && (*req.Group == "" || !oneLine(*req.Group, maxAppDN)) {
		errs[fGroup] = p.T("capp.error.group_required")
	}
	if c.Passwords && req.AppPasswordMaxAgeS == nil {
		errs[fAppAge] = p.T("capp.error.app_password_max_age", "max", p.Num(appAgeMaxDays))
	}
	if len(errs) > 0 {
		h.editPageTyped(w, p, a, &req, typed, errs, http.StatusUnprocessableEntity)
		return
	}
	switch h.run(w, r, p, appHref(a.Name), func() error {
		_, err := h.core.AdminAppEdit(r.Context(), p.who, a.Name, req)
		if p.refusedField(err, req.SecondFactor != nil && *req.SecondFactor, errs) {
			if errs[fGroup] != "" {
				errs[fGroup] = p.T("capp.error.group_required")
			}
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(appHref(a.Name), "app-saved"))
	case invalid:
		h.editPageTyped(w, p, a, &req, typed, errs, http.StatusUnprocessableEntity)
	case answered:
	}
}

// fileValues reads the form of an application of the file: the values,
// what was typed and the errors found so far; false for a form the page
// does not send.
func (p *panelPage) fileValues(r *http.Request, c *core.AppConsole, file core.AppValues) (req core.AppValues, typed, errs map[string]string, ok bool) {
	title := strings.TrimSpace(r.PostForm.Get(fTitle))
	req = core.AppValues{Title: &title}
	if !c.GroupFixed {
		g := strings.TrimSpace(r.PostForm.Get(fGroup))
		req.Group = &g
	}
	if c.TOTP {
		on := r.PostForm.Get(fSecond) != ""
		req.SecondFactor = &on
	}
	typed, errs = map[string]string{}, map[string]string{}
	if c.Passwords {
		age, ok := passwordsFrom(r, &req)
		if !ok {
			return req, nil, nil, false
		}
		typed[fAppAge] = age
	}
	if c.Inactivity {
		in, ok := p.inactiveFrom(r, &req, overValues(file, valuesOr(c.Stored)), errs)
		if !ok {
			return req, nil, nil, false
		}
		maps.Copy(typed, in)
	}
	if c.Recipient {
		place, basis := strings.TrimSpace(r.PostForm.Get(fPlace)), strings.TrimSpace(r.PostForm.Get(fBasis))
		req.DataLocation, req.TransferBasis = &place, &basis
		p.checkPlace(place, basis, errs)
	}
	return req, typed, errs, true
}

// resetValue returns one value of req to that of the file; false for a
// field the form has no such button for.
func resetValue(field string, req *core.AppValues, file core.AppValues, c *core.AppConsole) bool {
	switch field {
	case "":
	case fTitle:
		req.Title = file.Title
	case fGroup:
		if req.Group != nil {
			req.Group = file.Group
		}
	case fSecond:
		if req.SecondFactor != nil {
			req.SecondFactor = file.SecondFactor
		}
	case fPassword, fAppPassword, fAppAge:
		if !c.Passwords {
			return false
		}
		resetPasswords(field, req, file)
	case fInactiveAfter, fInactiveWarning, fInactiveRestore:
		if !c.Inactivity {
			return false
		}
		resetInactive(field, req, file)
	case fPlace, fBasis:
		if !c.Recipient {
			return false
		}
		resetPlace(field, req, file)
	default:
		return false
	}
	return true
}

// consoleAppAction starts a form about an application of the console:
// the role admin, a known name and the confirmation box ticked.
func (h *Handler) consoleAppAction(w http.ResponseWriter, r *http.Request) (*panelPage, string, bool) {
	p, ok := h.action(w, r, "apps.title")
	if !ok {
		return nil, "", false
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return nil, "", false
	}
	name := r.PostForm.Get(fName)
	if !profileOK(name) {
		h.Fail(w, r, http.StatusBadRequest)
		return nil, "", false
	}
	if r.PostForm.Get("confirm") == "" {
		web.Redirect(w, withNotice(appHref(name), "confirm-needed"))
		return nil, "", false
	}
	return p, name, true
}

func (h *Handler) appPassword(w http.ResponseWriter, r *http.Request) {
	p, name, ok := h.consoleAppAction(w, r)
	if !ok {
		return
	}
	var pw core.AppPassword
	switch h.run(w, r, p, appHref(name), func() (err error) {
		pw, err = h.core.AdminAppPassword(r.Context(), p.who, name)
		return err
	}) {
	case done:
		h.passwordPage(w, p, pw, false)
	case invalid:
		// A password set in the file is not reissued; the page did not
		// offer it.
		web.Redirect(w, withNotice(appHref(name), "changed"))
	case answered:
	}
}

func (h *Handler) appDelete(w http.ResponseWriter, r *http.Request) {
	p, name, ok := h.consoleAppAction(w, r)
	if !ok {
		return
	}
	switch h.run(w, r, p, appHref(name), func() error {
		return h.core.AdminAppDelete(r.Context(), p.who, name)
	}) {
	case done:
		web.Redirect(w, withNotice(pathApps, "app-deleted"))
	case invalid:
		web.Redirect(w, withNotice(appHref(name), "changed"))
	case answered:
	}
}

func (h *Handler) appExport(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "apps.title")
	if !ok {
		return
	}
	name := r.URL.Query().Get("name")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	out, err := h.core.AdminAppExport(r.Context(), p.who, name)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	file := out.Name
	if !appNameRe.MatchString(file) {
		file = "application"
	}
	w.Header().Set("Content-Type", "application/toml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`.toml"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(out.TOML)) //nolint:errcheck // the client went away
}

// consoleCard is what the page of an application offers the console.
type consoleCard struct {
	// Console: an application created in the console; else one of the
	// file the console may change.
	Console bool
	// Editable: the file lets the console change it now. Passwords and
	// Inactivity: the change takes the passwords of the application and
	// its lock for inactivity too.
	Editable   bool
	Passwords  bool
	Inactivity bool
	Edit       string
	Export     string
	// Created says who created it and when.
	Created string
	// Unapplied says why an application of the console does not apply.
	Unapplied []textPart
}

// cardOf fills the card of the console of an application page; nil when
// the console has nothing to offer.
func cardOf(p *panelPage, a *core.AppPage) *consoleCard {
	c := a.Console
	if c.Origin != core.AppFromConsole {
		if !c.Editable || !p.Admin() {
			return nil
		}
		return &consoleCard{Editable: true, Passwords: c.Passwords, Inactivity: c.Inactivity, Edit: pathAppEdit + "?" + url.Values{"name": {a.Name}}.Encode()}
	}
	card := &consoleCard{Console: true, Editable: c.Editable && p.Admin(),
		Export: pathAppExport + "?" + url.Values{"name": {a.Name}}.Encode()}
	if card.Editable && c.App != nil {
		card.Edit = pathAppEdit + "?" + url.Values{"name": {a.Name}}.Encode()
	}
	if c.App != nil && !c.App.Created.IsZero() {
		card.Created = p.T("capp.card.created", "by", c.App.CreatedBy, "time", p.Catalog().DayTime(c.App.Created, p.Now))
	}
	if a.NotApplied {
		if c.Key != "" {
			card.Unapplied = p.codeText("capp.card.unapplied_key", map[string]string{"key": c.Key})
			if c.ReadOnly {
				card.Unapplied = p.codeText("capp.card.unapplied_ro", map[string]string{"key": c.Key})
			}
		} else {
			card.Unapplied = []textPart{{Text: p.T("capp.card.unapplied")}}
		}
	}
	return card
}

// inputView is one text field of the form of an application.
type inputView struct {
	ID, Label, Hint, Value, Error string
	Mono, Focus                   bool
	Max                           int
}

// appInputs are the texts and bounds of the text fields of the form.
var appInputs = map[string]struct {
	label, hint string
	mono        bool
	limit       int
}{
	fName: {"capp.field.name", "capp.field.name_hint", true, maxAppName}, fTitle: {"capp.field.title", "", false, maxAppTitle},
	fBase: {"capp.field.base", "", true, maxAppDN}, fGroup: {"capp.field.group", "", true, maxAppDN},
	fFilter: {"capp.field.filter", "", true, maxAppFilter}, fAttrs: {"capp.field.attrs", "capp.field.attrs_hint", true, maxAppFilter},
	fBindDN: {"capp.field.bind_dn", "", true, maxAppDN},
}

// In describes the text field id.
func (p appFormView) In(id string) inputView {
	in := appInputs[id]
	v := inputView{ID: id, Label: p.T(in.label), Value: p.Values[id], Error: p.Errors[id], Mono: in.mono, Focus: p.FirstError == id, Max: in.limit}
	if in.hint != "" {
		v.Hint = p.T(in.hint)
	}
	return v
}
